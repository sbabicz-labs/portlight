package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// offer is a release as a server gives it out: the newest version, the list of checksums, its
// signature, and the program for this machine.
type offer struct {
	tag, list, sig string
	program        []byte
}

// publish serves one offer in place of GitHub, and counts the requests.
func publish(t *testing.T, o offer) *atomic.Int64 {
	t.Helper()
	var asked atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		switch r.URL.Path {
		case "/latest":
			http.Redirect(w, r, "/tag/"+o.tag, http.StatusFound)
		case "/download/" + o.tag + "/SHA256SUMS":
			io.WriteString(w, o.list)
		case "/download/" + o.tag + "/SHA256SUMS.sig":
			io.WriteString(w, o.sig+"\n")
		case "/download/" + o.tag + "/" + thisFile():
			w.Write(o.program)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	releases, web.Transport = srv.URL, srv.Client().Transport
	return &asked
}

func thisFile() string {
	name := "portlight-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

func listOf(program []byte, name string) string {
	sum := sha256.Sum256(program)
	return hex.EncodeToString(sum[:]) + "  " + name + "\n"
}

// seams puts the update code back the way it was when the test ends.
func seams(t *testing.T) {
	r, k, e, tr, v := releases, releaseKey, executable, web.Transport, version
	t.Cleanup(func() { releases, releaseKey, executable, web.Transport, version = r, k, e, tr, v })
}

func TestUpdate(t *testing.T) {
	seams(t)
	pub, key, _ := ed25519.GenerateKey(nil)
	_, otherKey, _ := ed25519.GenerateKey(nil)
	releaseKey = base64.StdEncoding.EncodeToString(pub)
	sign := func(k ed25519.PrivateKey, tag, list string) string {
		return base64.StdEncoding.EncodeToString(ed25519.Sign(k, []byte("portlight "+tag+"\n"+list)))
	}
	program, evil := []byte("the new program"), []byte("somebody else's program")
	list := listOf(program, thisFile())
	good := offer{"v9.9.9", list, sign(key, "v9.9.9", list), program}

	dir := t.TempDir()
	exe := filepath.Join(dir, "portlight")
	executable = func() (string, error) { return exe, nil }
	update := func(o offer, have string) (int, string, string) {
		t.Helper()
		publish(t, o)
		version = have
		if err := os.WriteFile(exe, []byte("the old program"), 0o755); err != nil {
			t.Fatal(err)
		}
		var out, errs bytes.Buffer
		code := run([]string{"-update"}, strings.NewReader(""), &out, &errs)
		now, _ := os.ReadFile(exe)
		if files, _ := os.ReadDir(dir); len(files) != 1 {
			t.Errorf("%d files in the folder after the update, want the program alone", len(files))
		}
		return code, out.String() + errs.String(), string(now)
	}

	code, said, now := update(good, "v1.0.0")
	if code != 0 || now != "the new program" || !strings.Contains(said, "from v1.0.0 to v9.9.9") {
		t.Fatalf("a signed release: exit %d, the file holds %q, said %q", code, now, said)
	}
	if st, _ := os.Stat(exe); runtime.GOOS != "windows" && st.Mode().Perm() != 0o755 {
		t.Errorf("the new file has mode %v, want that of the old one", st.Mode().Perm())
	}
	if code, said, now := update(good, ""); code != 0 || now != "the new program" { // a build that is no release
		t.Errorf("update of a development build: exit %d, the file holds %q, said %q", code, now, said)
	}
	if code, said, now := update(good, "v9.9.9"); code != 0 || now != "the old program" || !strings.Contains(said, "newest") {
		t.Errorf("already the newest: exit %d, the file holds %q, said %q", code, now, said)
	}
	if code, said, now := update(good, "v10.0.0"); code != 0 || now != "the old program" || !strings.Contains(said, "newest") {
		t.Errorf("newer than the newest release: exit %d, the file holds %q, said %q", code, now, said)
	}

	evilList := listOf(evil, thisFile())
	huge := strings.Repeat("#", 1<<16) + list
	for name, c := range map[string]struct {
		o    offer
		says string
	}{
		"signed with another key":                 {offer{"v9.9.9", evilList, sign(otherKey, "v9.9.9", evilList), evil}, "not signed"},
		"the list changed after it was signed":    {offer{"v9.9.9", evilList, good.sig, evil}, "not signed"},
		"an older release under a newer name":     {offer{"v9.9.9", list, sign(key, "v1.0.1", list), program}, "not signed"},
		"no signature":                            {offer{"v9.9.9", list, "", program}, "not signed"},
		"a program that is not on the list":       {offer{"v9.9.9", list, good.sig, evil}, "not the file"},
		"no program for this machine":             {offer{"v9.9.9", listOf(program, "portlight-plan9-mips"), sign(key, "v9.9.9", listOf(program, "portlight-plan9-mips")), program}, "no file named"},
		"a list that is far too long":             {offer{"v9.9.9", huge, sign(key, "v9.9.9", huge), program}, "larger than expected"},
		"an answer that names no version":         {offer{"latest", list, good.sig, program}, "newest version"},
		"a version with more than a number in it": {offer{"v9.9.9-rc1", list, sign(key, "v9.9.9-rc1", list), program}, "newest version"},
	} {
		code, said, now := update(c.o, "v1.0.0")
		if code != 2 || now != "the old program" || !strings.Contains(said, c.says) {
			t.Errorf("%s: exit %d, the file holds %q, said %q (want exit 2, the old program, and %q)", name, code, now, said, c.says)
		}
	}
}

// What GitHub answers is text from outside. Whatever it is, only a plain version number passes:
// that is what goes into a message and into the address of a download.
func FuzzRelease(f *testing.F) {
	for _, s := range []string{"v1.2.3", "v1.2.3\n##[error]x", "v1/../../x", "latest", "v1.2.3?x=1", "v٣.1.1", "v0.-1.0", "v+1.0.0"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, tag string) {
		if _, ok := release(tag); ok && strings.Trim(tag, "v0123456789.") != "" {
			t.Fatalf("release(%q) passes", tag)
		}
	})
}

func TestNewerVersionIsNoticed(t *testing.T) {
	seams(t)
	home := t.TempDir()
	for _, k := range []string{"HOME", "XDG_CACHE_HOME", "LocalAppData"} {
		t.Setenv(k, home)
	}
	asked := publish(t, offer{tag: "v1.10.0"})

	version = "v1.9.3"
	if got := newer(); got != "v1.10.0" || asked.Load() != 1 {
		t.Fatalf("newer() = %q after %d requests, want v1.10.0 after 1", got, asked.Load())
	}
	for have, want := range map[string]string{"v1.9.3": "v1.10.0", "v1.10.0": "", "v2.0.0": "", "": "", "v1.9.3-0.20261223-abcdef": ""} {
		version = have
		if got := newer(); got != want {
			t.Errorf("this is %q and v1.10.0 is out: newer() = %q, want %q", have, got, want)
		}
	}
	if asked.Load() != 1 {
		t.Errorf("%d requests within a day, want 1", asked.Load())
	}

	// A day later GitHub is asked again. It cannot be reached: the old answer stays, and the
	// next try is a day away.
	dir, _ := os.UserCacheDir()
	kept := filepath.Join(dir, "portlight", "latest")
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(kept, old, old); err != nil {
		t.Fatal(err)
	}
	releases, version = "https://127.0.0.1:"+strconv.Itoa(closedPort(t)), "v1.9.3"
	if got := newer(); got != "v1.10.0" {
		t.Errorf("GitHub out of reach: newer() = %q, want the kept answer", got)
	}
	if st, _ := os.Stat(kept); time.Since(st.ModTime()) > time.Hour {
		t.Error("a try that failed is tried again on the next run, want a day later")
	}

	// Where the day cannot be written down, nobody is asked: here a folder stands where the file belongs.
	asked = publish(t, offer{tag: "v9.9.9"})
	os.Remove(kept)
	os.Mkdir(kept, 0o700)
	os.Chtimes(kept, old, old)
	if got := newer(); got != "" || asked.Load() != 0 {
		t.Errorf("the answer cannot be kept: newer() = %q after %d requests, want none", got, asked.Load())
	}
	os.Remove(kept)

	// A run that is not on a terminal asks nobody, and neither does one in CI, under sudo or one that was told not to.
	if code, out, _ := scan(t, "-p", strconv.Itoa(serve(t, "")), "127.0.0.1"); code != 0 || asked.Load() != 0 || strings.Contains(out, "is out") {
		t.Errorf("a scan without a terminal: exit %d, %d requests, output %q", code, asked.Load(), out)
	}
	version = "v1.9.3"
	var out, errs, said bytes.Buffer
	if code := run([]string{"-version"}, strings.NewReader(""), &out, &errs); code != 0 || out.String() != "portlight v1.9.3\n" || errs.Len() != 0 || asked.Load() != 0 {
		t.Errorf("-version without a terminal: exit %d, printed %q and %q, %d requests", code, out.String(), errs.String(), asked.Load())
	}
	out.Reset()
	if run([]string{"-h"}, strings.NewReader(""), &out, &errs); !strings.HasPrefix(out.String(), "portlight v1.9.3\n") {
		t.Errorf("the help does not start with the version:\n%.80s", out.String())
	}
	if notice(&said, ""); said.Len() != 0 {
		t.Errorf("a notice without a newer version: %q", said.String())
	}
	if notice(&said, "v1.10.0"); said.String() != "portlight v1.10.0 is out, this is v1.9.3. To update: portlight -update\n" {
		t.Errorf("the notice reads %q", said.String())
	}
	if null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
		if isTerminal(null) {
			t.Error("the null device counts as a terminal")
		}
		null.Close()
	}
	t.Setenv("CI", "")
	t.Setenv("PORTLIGHT_NO_UPDATE_CHECK", "")
	t.Setenv("SUDO_USER", "root")
	if mayAsk(true) {
		t.Error("mayAsk says yes under sudo")
	}
	t.Setenv("SUDO_USER", "")
	if !mayAsk(true) || mayAsk(false) {
		t.Error("mayAsk: want yes on a terminal and no elsewhere")
	}
	t.Setenv("CI", "true")
	if mayAsk(true) {
		t.Error("mayAsk says yes in CI")
	}
	t.Setenv("CI", "")
	t.Setenv("PORTLIGHT_NO_UPDATE_CHECK", "1")
	if mayAsk(true) {
		t.Error("mayAsk says yes with PORTLIGHT_NO_UPDATE_CHECK set")
	}

	for tag, want := range map[string]bool{"v1.2.3": true, "v0.0.0": true, "1.2.3": false, "v1.2": false, "v1.2.3.4": false,
		"v01.2.3": false, "v1.2.3-rc1": false, "v1.+2.3": false, "v0.-1.0": false, "v1.2.3\n": false, "v1.2.x": false, "v1234567.0.0": false, "": false} {
		if _, ok := release(tag); ok != want {
			t.Errorf("release(%q) = %v, want %v", tag, ok, want)
		}
	}
	if !older([3]int{1, 9, 3}, [3]int{1, 10, 0}) || older([3]int{2, 0, 0}, [3]int{1, 10, 0}) || older([3]int{1, 0, 0}, [3]int{1, 0, 0}) {
		t.Error("older compares the numbers of a version wrongly")
	}
}
