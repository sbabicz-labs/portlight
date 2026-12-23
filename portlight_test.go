package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// serve opens a port on this machine. Every connection gets the greeting, if there is one.
func serve(t *testing.T, greeting string) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.Write([]byte(greeting))
				c.SetReadDeadline(time.Now().Add(2 * time.Second))
				c.Read(make([]byte, 64)) // hold the connection until the scanner is done with it
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// closedPort is a port that was just free: connecting to it is refused.
func closedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func portOf(t *testing.T, url string) int {
	t.Helper()
	_, p, _ := net.SplitHostPort(strings.SplitN(url, "//", 2)[1])
	n, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// scan runs the command line and returns its exit code, standard output and parsed JSON lines.
func scan(t *testing.T, args ...string) (int, string, []Result) {
	t.Helper()
	var out, errs bytes.Buffer
	code := run(args, strings.NewReader(""), &out, &errs)
	var results []Result
	for _, line := range strings.Split(out.String(), "\n") {
		var r Result
		if json.Unmarshal([]byte(line), &r) == nil && r.Port != 0 {
			results = append(results, r)
		}
	}
	if code == 2 {
		return code, errs.String(), nil
	}
	return code, out.String(), results
}

func TestOrderVisitsEveryProbeOnce(t *testing.T) {
	for _, n := range []uint64{1, 2, 3, 4, 5, 16, 17, 1000, 65537, 300000} {
		for _, key := range []uint64{0, 1, 0xdeadbeef} {
			order, seen := newPerm(n, key), make([]bool, n)
			for i := uint64(0); i < n; i++ {
				j := order.at(i)
				if j >= n || seen[j] {
					t.Fatalf("n=%d key=%d: step %d gave %d, out of range or for the second time", n, key, i, j)
				}
				seen[j] = true
			}
		}
	}
	// And it is scrambled: one host's ports do not come in a row.
	order, inRow := newPerm(100000, 7), 0
	for i := uint64(1); i < 1000; i++ {
		if order.at(i) == order.at(i-1)+1 {
			inRow++
		}
	}
	if inRow > 10 {
		t.Errorf("%d of 1000 steps went to the next number: that is a sweep, not a scramble", inRow)
	}
}

func TestPorts(t *testing.T) {
	got, err := parsePorts("80, 22,8000-8002,mail,22")
	want := "[22 25 80 110 143 465 587 993 995 8000 8001 8002]"
	if err != nil || fmt.Sprint(got) != want {
		t.Errorf("got %v %v, want %s", got, err, want)
	}
	if all, _ := parsePorts("all"); len(all) != 65535 || all[0] != 1 || all[65534] != 65535 {
		t.Errorf("all: %d ports", len(all))
	}
	if common, _ := parsePorts("common"); len(common) != len(services) {
		t.Errorf("common: %d ports, services: %d", len(common), len(services))
	}
	for name, ports := range sets {
		for _, p := range ports {
			if services[p] == "" {
				t.Errorf("set %s: port %d has no name", name, p)
			}
		}
	}
	for _, bad := range []string{"0", "65536", "90-80", "ssh", "1-", "", ",", "-5", "8e3"} {
		if got, err := parsePorts(bad); err == nil {
			t.Errorf("%q was accepted as %v", bad, got)
		}
	}
}

func TestTargets(t *testing.T) {
	ctx := context.Background()
	exclude, err := parsePrefixes("10.0.0.2,10.0.0.8/29")
	if err != nil {
		t.Fatal(err)
	}
	got, err := expand(ctx, []string{"10.0.0.0/28", "10.0.0.1", "::ffff:10.0.0.3", "2001:db8::/127"}, exclude)
	var ips []string
	for _, x := range got {
		ips = append(ips, x.ip.String())
	}
	want := "10.0.0.0 10.0.0.1 10.0.0.3 10.0.0.4 10.0.0.5 10.0.0.6 10.0.0.7 2001:db8:: 2001:db8::1"
	if err != nil || strings.Join(ips, " ") != want {
		t.Errorf("got %v %v\nwant %s", ips, err, want)
	}
	if full, err := expand(ctx, []string{"10.1.0.0/16"}, nil); err != nil || len(full) != maxAddrs {
		t.Errorf("a /16 must fit: %d addresses, %v", len(full), err)
	}
	for _, tooMany := range [][]string{{"10.0.0.0/15"}, {"10.1.0.0/16", "10.2.0.1"}, {"2001:db8::/64"}} {
		if _, err := expand(ctx, tooMany, nil); err == nil || !strings.Contains(err.Error(), "more than 65536") {
			t.Errorf("%v: got %v, want a refusal", tooMany, err)
		}
	}
	for _, bad := range []string{"a b", "host:22", "http://x", "x\n::error::y", "-x", "é.example", strings.Repeat("a", 254)} {
		if _, err := expand(ctx, []string{bad}, nil); err == nil || !strings.Contains(err.Error(), "is not a host name") {
			t.Errorf("%q: got %v, want a refusal before any lookup", bad, err)
		}
	}
	if _, err := parsePrefixes("10.0.0.300"); err == nil {
		t.Error("a bad -exclude was accepted")
	}
}

func TestStates(t *testing.T) {
	open, closed := serve(t, ""), closedPort(t)
	code, out, results := scan(t, "-json", "-all", "-timeout", "300ms", "-p", fmt.Sprintf("%d,%d", open, closed), "127.0.0.1")
	states := map[int]string{}
	for _, r := range results {
		states[r.Port] = r.State
	}
	if code != 0 || states[open] != "open" || states[closed] != "closed" || len(results) != 2 {
		t.Errorf("exit %d, states %v\n%s", code, states, out)
	}
	// 192.0.2.0/24 is reserved for documentation: nothing answers there, or there is no route at all.
	_, out, results = scan(t, "-json", "-all", "-timeout", "300ms", "-retries", "1", "-p", "9", "192.0.2.1")
	if len(results) != 1 || results[0].State != "filtered" {
		t.Errorf("no answer must be filtered:\n%s", out)
	}
	// Without -all the JSON holds open ports only, and the table says so in words.
	if _, out, results = scan(t, "-json", "-p", strconv.Itoa(closed), "127.0.0.1"); len(results) != 0 {
		t.Errorf("a closed port was listed:\n%s", out)
	}
	if _, out, _ = scan(t, "-p", strconv.Itoa(closed), "127.0.0.1"); !strings.Contains(out, "No open ports.") || !strings.Contains(out, "0 open, 1 closed, 0 filtered") {
		t.Errorf("table of an empty scan:\n%s", out)
	}
}

func TestBanner(t *testing.T) {
	web := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "demo/1.0")
		if r.Method != "HEAD" || r.UserAgent() != "portlight" {
			w.WriteHeader(400)
		}
	}
	plain, secure := httptest.NewServer(http.HandlerFunc(web)), httptest.NewTLSServer(http.HandlerFunc(web))
	defer plain.Close()
	defer secure.Close()
	ssh := serve(t, "SSH-2.0-OpenSSH_9.9\r\nsecond line")
	silent := serve(t, "")
	ports := fmt.Sprintf("%d,%d,%d,%d", ssh, portOf(t, plain.URL), portOf(t, secure.URL), silent)
	code, out, results := scan(t, "-banner", "-json", "-timeout", "1s", "-p", ports, "127.0.0.1")
	by := map[int]Result{}
	for _, r := range results {
		by[r.Port] = r
	}
	if code != 0 || len(results) != 4 {
		t.Fatalf("exit %d, %d results:\n%s", code, len(results), out)
	}
	if r := by[ssh]; r.Banner != "SSH-2.0-OpenSSH_9.9" || r.TLS != nil || r.HTTP != nil {
		t.Errorf("ssh: %+v", r)
	}
	if r := by[portOf(t, plain.URL)]; r.HTTP == nil || r.HTTP.Status != 200 || r.HTTP.Server != "demo/1.0" || r.TLS != nil {
		t.Errorf("http: %+v %+v", r, r.HTTP)
	}
	if r := by[portOf(t, secure.URL)]; r.TLS == nil || !strings.HasPrefix(r.TLS.Version, "TLS 1.") || len(r.TLS.NotAfter) != 10 ||
		len(r.TLS.Names) == 0 || r.HTTP == nil || r.HTTP.Status != 200 || r.HTTP.Server != "demo/1.0" {
		t.Errorf("https: %+v %+v %+v", r, r.TLS, r.HTTP)
	}
	if r := by[silent]; r.Banner != "" || r.TLS != nil || r.HTTP != nil || r.State != "open" {
		t.Errorf("a silent port: %+v", r)
	}
}

// A scanned host chooses its banner. Nothing in it may start a line, give a command to the CI
// runner, or break out of the table of the Markdown report.
func TestHostileBanner(t *testing.T) {
	port := serve(t, "\x1b[2J|x|`<img src=x>`\x00\xff"+strings.Repeat("A", 300)+"\n::error::owned\n")
	summary := filepath.Join(t.TempDir(), "summary.md")
	t.Setenv("GITHUB_ACTIONS", "true")
	code, out, _ := scan(t, "-banner", "-allow", "none", "-summary", summary, "-p", strconv.Itoa(port), "127.0.0.1")
	md, _ := os.ReadFile(summary)
	for name, text := range map[string]string{"table": out, "summary": string(md)} {
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "::") && !strings.HasPrefix(line, "::error title=Unexpected open port::127.0.0.1:") {
				t.Errorf("%s: a line the host chose reaches the runner: %q", name, line)
			}
		}
		if strings.ContainsAny(text, "\x1b\x00") || strings.Contains(text, "owned") || len(text) > 1500 {
			t.Errorf("%s: raw bytes, a second line or an unbounded banner got through:\n%q", name, text)
		}
	}
	if code != 1 || !strings.Contains(out, "UNEXPECTED  .[2J|x|`<img src=x>`..AAAA") {
		t.Errorf("exit %d, table:\n%s", code, out)
	}
	if !strings.Contains(string(md), "`.[2J/x/'<img src=x>'..AAAA") || strings.Count(string(md), "|") != 3*6 {
		t.Errorf("summary:\n%s", md)
	}
}

func TestExpectations(t *testing.T) {
	open, other := serve(t, ""), serve(t, "")
	ports := fmt.Sprintf("%d,%d", open, other)
	dir := t.TempDir()
	first, second := filepath.Join(dir, "first.json"), filepath.Join(dir, "second.json")

	if code, out, _ := scan(t, "-p", ports, "-o", first, "127.0.0.1"); code != 0 || strings.Contains(out, "Unexpected") {
		t.Fatalf("without expectations nothing is unexpected: exit %d\n%s", code, out)
	}
	if code, out, _ := scan(t, "-p", ports, "-allow", strconv.Itoa(open), "127.0.0.1"); code != 1 ||
		!strings.Contains(out, fmt.Sprintf("Unexpected: 127.0.0.1:%d is open", other)) || strings.Contains(out, fmt.Sprintf("Unexpected: 127.0.0.1:%d ", open)) {
		t.Errorf("-allow: exit %d\n%s", code, out)
	}
	if code, out, _ := scan(t, "-p", ports, "-allow", "none", "127.0.0.1"); code != 1 || strings.Count(out, "Unexpected: ") != 2 {
		t.Errorf("-allow none: exit %d\n%s", code, out)
	}
	// A name can have several addresses and each is scanned, so a finding on a name says where.
	if code, out, _ := scan(t, "-p", strconv.Itoa(open), "-allow", "none", "localhost"); code != 1 ||
		!strings.Contains(out, fmt.Sprintf("Unexpected: localhost:%d is open on 127.0.0.1\n", open)) {
		t.Errorf("a host name: exit %d\n%s", code, out)
	}
	if code, out, _ := scan(t, "-p", ports, "-baseline", first, "127.0.0.1"); code != 0 || strings.Contains(out, "Unexpected") {
		t.Errorf("same as the baseline: exit %d\n%s", code, out)
	}

	// A third port opens, and the baseline port `other` is no longer scanned at all.
	third := serve(t, "")
	code, out, results := scan(t, "-json", "-p", fmt.Sprintf("%d,%d", open, third), "-baseline", first, "-o", second, "127.0.0.1")
	if code != 1 || len(results) != 2 || results[0].Unexpected == results[1].Unexpected {
		t.Errorf("a new port: exit %d\n%s", code, out)
	}
	for _, r := range results {
		if r.Unexpected != (r.Port == third) {
			t.Errorf("port %d: unexpected=%v", r.Port, r.Unexpected)
		}
	}
	// The baseline port that is closed now is reported, and does not fail the run.
	gone := closedPort(t)
	os.WriteFile(first, []byte(fmt.Sprintf(`{"host":"127.0.0.1","port":%d,"state":"open"}`+"\n\n"+`{"host":"127.0.0.1","port":%d,"state":"closed"}`+"\n", gone, open)), 0o644)
	if code, out, _ := scan(t, "-p", strconv.Itoa(gone), "-baseline", first, "127.0.0.1"); code != 0 || !strings.Contains(out, fmt.Sprintf("No longer open: 127.0.0.1:%d", gone)) {
		t.Errorf("a port that closed: exit %d\n%s", code, out)
	}
	if code, out, _ := scan(t, "-p", strconv.Itoa(open), "-baseline", first, "127.0.0.1"); code != 1 {
		t.Errorf("a port the baseline saw closed is not expected to be open: exit %d\n%s", code, out)
	}
	os.WriteFile(first, []byte("not json\n"), 0o644)
	if code, out, _ := scan(t, "-baseline", first, "127.0.0.1"); code != 2 || !strings.Contains(out, "line 1") {
		t.Errorf("a broken baseline: exit %d\n%s", code, out)
	}
}

// From a machine with IPv6 switched off, a connection to an IPv6 address fails at once with "no
// local address". Version 1.0.0 took that for a shortage of local ports and asked again without end.
func TestUnreachableFromHere(t *testing.T) {
	real := connect
	defer func() { connect = real }()
	connect = func(context.Context, time.Duration, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EADDRNOTAVAIL)}
	}
	done := make(chan Result, 1)
	go func() {
		done <- scanner{timeout: time.Second, pace: newPace(1000)}.probe(context.Background(), target{"h.example", netip.MustParseAddr("2001:db8::1")}, 80)
	}()
	select {
	case r := <-done:
		if r.State != "filtered" {
			t.Errorf("an address this machine cannot reach is %s, want filtered", r.State)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still asking after 10 seconds")
	}
}

func TestCommandLine(t *testing.T) {
	open := serve(t, "")
	list := filepath.Join(t.TempDir(), "targets.txt")
	os.WriteFile(list, []byte("# my hosts\n127.0.0.1, 127.0.0.2  # two on one line\n\n"), 0o644)
	// Options after the target, targets from a file, an excluded address.
	code, out, results := scan(t, "127.0.0.1", "-json", "-i", list, "-exclude", "127.0.0.2", "-p", strconv.Itoa(open))
	if code != 0 || len(results) != 1 || results[0].Host != "127.0.0.1" || results[0].RTT <= 0 {
		t.Errorf("exit %d\n%s", code, out)
	}
	for _, bad := range [][]string{{}, {"-rate", "0", "x"}, {"-c", "0", "x"}, {"-timeout", "0s", "x"}, {"-nope"}, {"-p", "x", "127.0.0.1"},
		{"-allow", "x", "127.0.0.1"}, {"-i", "/nonexistent", "x"}, {"-exclude", "127.0.0.1", "127.0.0.1"}, {"-baseline", "/nonexistent", "127.0.0.1"}} {
		if code, _, _ := scan(t, bad...); code != 2 {
			t.Errorf("%v: exit %d, want 2", bad, code)
		}
	}
	if code, out, _ := scan(t, "-h"); code != 0 || !strings.Contains(out, "Usage: portlight") {
		t.Errorf("-h: exit %d\n%s", code, out)
	}
}

func TestPaceAdapts(t *testing.T) {
	p, now := newPace(10000), time.Now()
	prompt := func(n int, every time.Duration) {
		for i := 0; i < n; i++ {
			now = now.Add(every)
			p.answered(now, 2*time.Millisecond, false)
		}
	}
	near := func(what string, want float64) {
		t.Helper()
		if p.rate < want*0.98 || p.rate > want*1.02 {
			t.Errorf("%s: %.0f a second, want about %.0f", what, p.rate, want)
		}
	}
	near("the start", 1000)
	p.grew = now
	prompt(1000, time.Millisecond)
	near("one second of prompt answers", 2000)
	prompt(10, time.Second) // ten answers in ten seconds: each buys 50 ms
	near("sparse answers", 2000*1.414)
	prompt(5000, time.Millisecond)
	near("the limit", 10000)
	if p.lossy(now) {
		t.Error("no packet was lost yet")
	}

	now = now.Add(time.Second)
	p.answered(now, 1010*time.Millisecond, false) // its SYN had to be sent twice
	p.answered(now, 1010*time.Millisecond, false) // the same event: no second cut
	near("a lost packet", 5000)
	if !p.lossy(now.Add(29*time.Second)) || p.lossy(now.Add(31*time.Second)) {
		t.Error("a lost packet must count for 30 seconds")
	}
	now = now.Add(1001 * time.Millisecond)
	p.answered(now, time.Millisecond, true) // answered only when asked again
	near("a retry was needed", 2500)
	for i := 0; i < 10; i++ {
		now = now.Add(2 * time.Second)
		p.answered(now, time.Second, false)
	}
	near("the floor", 100)

	p = newPace(50)
	near("a limit below the start", 50)
	p.answered(now, time.Second, false)
	prompt(100, time.Millisecond)
	near("a limit below the floor", 50)
}

func TestPace(t *testing.T) {
	targets := []target{{"127.0.0.1", netip.MustParseAddr("127.0.0.1")}}
	ports := make([]int, 40)
	for i := range ports {
		ports[i] = closedPort(t)
	}
	var probes atomic.Int32
	start := time.Now()
	scanner{timeout: time.Second, rate: 100, conc: 100}.run(context.Background(), targets, ports, 1, func(Result) { probes.Add(1) })
	// 40 starts at 100 a second take 0.4 s, less the 50 ms the pace may catch up.
	if took, n := time.Since(start), probes.Load(); n != 40 || took < 300*time.Millisecond || took > 2*time.Second {
		t.Errorf("%d probes in %v at 100 per second", n, took)
	}
}
