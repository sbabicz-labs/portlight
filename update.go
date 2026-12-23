// The notice that a newer version is out, and -update.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Variables, so that the tests can use a server and a key of their own.
var (
	releases = "https://github.com/sbabicz-labs/portlight/releases"
	// The public half of the Ed25519 key that signs the checksums of every release, in base64.
	releaseKey = "fvUm801i1fSMufjP7Fyx4gNmOEvg7XTLHu0beM214SQ="
	executable = os.Executable
	web        = &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) >= 5 {
			return errors.New("redirect refused")
		}
		return nil
	}}
)

// release reads a version such as "v1.2.3". Anything else is not a release: a build from a
// branch, for example.
func release(tag string) (v [3]int, ok bool) {
	parts := strings.Split(strings.TrimPrefix(tag, "v"), ".")
	if !strings.HasPrefix(tag, "v") || len(parts) != 3 {
		return v, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || len(p) > 6 || p != strconv.Itoa(n) { // digits only: no sign, no leading zero
			return v, false
		}
		v[i] = n
	}
	return v, true
}

func older(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// latest asks GitHub for the newest release. The answer is a redirect to the page of that
// release; only a version number is taken from it.
func latest(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, releases+"/latest", nil)
	if err != nil {
		return "", err
	}
	c := *web
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	tag := path.Base(resp.Header.Get("Location"))
	if _, ok := release(tag); !ok {
		return "", errors.New("the answer names no release")
	}
	return tag, nil
}

// mayAsk says whether this run may look for a newer version: only for a person at a terminal,
// never in CI, and not at all with PORTLIGHT_NO_UPDATE_CHECK set. Under sudo it would leave a
// file of root's in the user's cache folder, so it does not look there either.
func mayAsk(live bool) bool {
	return live && os.Getenv("CI") == "" && os.Getenv("PORTLIGHT_NO_UPDATE_CHECK") == "" && os.Getenv("SUDO_USER") == ""
}

// notice says that a newer version is out, if one is.
func notice(w io.Writer, tag string) {
	if tag != "" {
		fmt.Fprintf(w, "portlight %s is out, this is %s. To update: portlight -update\n", tag, buildVersion())
	}
}

// newer returns the newest release if this build is older than it. GitHub is asked once a day at
// most: the answer is kept in the user's cache folder, and so is the day of a try that failed.
// The day is written down before the question goes out. Where it cannot be written, nothing is
// asked: otherwise every run would ask.
func newer() string {
	cur, ok := release(buildVersion())
	dir, err := os.UserCacheDir()
	if !ok || err != nil {
		return ""
	}
	file := filepath.Join(dir, "portlight", "latest")
	kept, _ := os.ReadFile(file)
	tag := strings.TrimSpace(string(kept))
	if st, err := os.Stat(file); err != nil || time.Since(st.ModTime()) > 24*time.Hour {
		os.MkdirAll(filepath.Dir(file), 0o700)
		if os.WriteFile(file, []byte(tag+"\n"), 0o600) == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if t, err := latest(ctx); err == nil {
				tag = t
				os.WriteFile(file, []byte(tag+"\n"), 0o600)
			}
		}
	}
	if v, ok := release(tag); ok && older(cur, v) {
		return tag
	}
	return ""
}

// fetch downloads one file of a release into w, and gives up on a file larger than max.
func fetch(ctx context.Context, url string, max int64, w io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := web.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP status %d", path.Base(url), resp.StatusCode)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, max+1))
	if err == nil && n > max {
		err = fmt.Errorf("%s is larger than expected", path.Base(url))
	}
	return err
}

// selfUpdate replaces this program with the newest release. It changes nothing unless the
// release's list of checksums is signed with portlight's key and the downloaded file is on that
// list.
func selfUpdate(ctx context.Context, out io.Writer) error {
	have := buildVersion()
	tag, err := latest(ctx)
	if err != nil {
		return fmt.Errorf("cannot ask GitHub for the newest version: %v", err)
	}
	newest, _ := release(tag)
	if cur, ok := release(have); ok && !older(cur, newest) {
		fmt.Fprintf(out, "portlight %s is the newest version.\n", have)
		return nil
	}

	// The signature covers the version and the list. So a list that the key did not sign is
	// refused, and so is the signed list of an older release offered under a newer name.
	base := releases + "/download/" + tag + "/"
	var sums, sig bytes.Buffer
	if err := fetch(ctx, base+"SHA256SUMS", 1<<16, &sums); err != nil {
		return err
	}
	if err := fetch(ctx, base+"SHA256SUMS.sig", 1<<10, &sig); err != nil {
		return err
	}
	key, _ := base64.StdEncoding.DecodeString(releaseKey)
	signature, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(sig.String()))
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte("portlight "+tag+"\n"), sums.Bytes()...), signature) {
		return fmt.Errorf("%s is not signed with portlight's key. Nothing was changed", tag)
	}
	name := "portlight-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	want := ""
	for _, line := range strings.Split(sums.String(), "\n") {
		if sum, file, ok := strings.Cut(line, "  "); ok && file == name {
			want = sum
		}
	}
	if want == "" {
		return fmt.Errorf("%s has no file named %s", tag, name)
	}

	exe, err := executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(exe), ".portlight-*") // next to the old file, so that the swap is one rename
	if err != nil {
		return fmt.Errorf("%v. Run it with the right to change that folder, with sudo for example", err)
	}
	defer os.Remove(tmp.Name())
	hash := sha256.New()
	err = fetch(ctx, base+name, 64<<20, io.MultiWriter(tmp, hash))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != want {
		return fmt.Errorf("the downloaded %s is not the file that %s lists. Nothing was changed", name, tag)
	}
	mode := os.FileMode(0o755)
	if st, err := os.Stat(exe); err == nil {
		mode = st.Mode().Perm()
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	if runtime.GOOS == "windows" { // a running program cannot be overwritten there, but it can be moved aside
		os.Remove(exe + ".old")
		if err := os.Rename(exe, exe+".old"); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp.Name(), exe); err != nil {
		if runtime.GOOS == "windows" {
			os.Rename(exe+".old", exe)
		}
		return err
	}
	fmt.Fprintf(out, "Updated %s from %s to %s.\n", exe, have, tag)
	return nil
}
