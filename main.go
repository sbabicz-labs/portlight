// portlight scans the hosts and networks you run for open TCP ports.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"os/signal"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"text/tabwriter"
	"time"
	"unicode"
)

const usage = `portlight %s

portlight scans the hosts and networks you run for open TCP ports.

Usage: portlight [options] target...

Targets are host names, IP addresses and CIDR ranges, IPv4 or IPv6: at most 65,536 addresses in one run.

What to scan
  -p LIST          ports: numbers, ranges and sets, for example 22,80,8000-8100,db   (default: common)
                   sets: common (%d ports), web, db, mail, remote, files, infra, ics, all
  -i FILE          read more targets from FILE, one or more per line; "-" reads standard input
  -exclude LIST    addresses and CIDR ranges to leave out

How to scan
  -rate N          the most new connections per second   (default: 10000)
                   A scan starts at 1000 and speeds up while answers come back promptly.
  -c N             connections open at the same time   (default: 1000)
  -timeout TIME    how long to wait for an answer   (default: 1.5s)
  -retries N       how often to ask again after no answer   (default: 0, and once on its own
                   while the scan sees packets get lost)
  -banner          say what answers on each open port: its banner, TLS certificate and HTTP server

What to report
  -json            print one JSON object per open port instead of the table
  -all             include closed and filtered ports in the JSON
  -o FILE          also write the results to FILE as JSON lines
  -summary FILE    append a Markdown report to FILE; in GitHub Actions use "$GITHUB_STEP_SUMMARY"
  -q               no progress line

What to expect
  -allow LIST      ports that may be open, written like -p, or "none"
  -baseline FILE   the -o file of an earlier run: what was open then may be open now
                   With either option, any other open port is unexpected.

  -version         print the version, and on a terminal whether a newer one is out
  -update          replace this program with the newest release, once its signature is checked

After a scan on a terminal, portlight says when a newer version is out. For that it asks
github.com once a day at most, and never in CI, in a pipe or with -q.
PORTLIGHT_NO_UPDATE_CHECK=1 switches it off.

Exit code: 0 the scan ran, 1 an unexpected port is open, 2 the scan could not run.
`

var version = "" // set by the release build

func buildVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version // what `go install ...@version` records
	}
	return "dev"
}

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// An error message repeats what was typed: a target, a path. It stays on one line and carries
	// no CI command, whatever was in there.
	fail := func(format string, a ...any) int {
		msg := strings.Map(func(r rune) rune {
			if unicode.IsPrint(r) {
				return r
			}
			return '.'
		}, fmt.Sprintf(format, a...))
		fmt.Fprintln(stderr, "portlight: "+defuse(msg))
		return 2
	}
	var o struct {
		ports, input, exclude, allow, baseline, out, summary string
		rate, conc, retries                                  int
		timeout                                              time.Duration
		banner, json, all, quiet, version, update            bool
	}
	fs := flag.NewFlagSet("portlight", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // errors and help are printed below, once
	fs.StringVar(&o.ports, "p", "common", "")
	fs.StringVar(&o.input, "i", "", "")
	fs.StringVar(&o.exclude, "exclude", "", "")
	fs.IntVar(&o.rate, "rate", 10000, "")
	fs.IntVar(&o.conc, "c", 1000, "")
	fs.DurationVar(&o.timeout, "timeout", 1500*time.Millisecond, "")
	fs.IntVar(&o.retries, "retries", 0, "")
	fs.BoolVar(&o.banner, "banner", false, "")
	fs.BoolVar(&o.json, "json", false, "")
	fs.BoolVar(&o.all, "all", false, "")
	fs.StringVar(&o.out, "o", "", "")
	fs.StringVar(&o.summary, "summary", "", "")
	fs.BoolVar(&o.quiet, "q", false, "")
	fs.StringVar(&o.allow, "allow", "", "")
	fs.StringVar(&o.baseline, "baseline", "", "")
	fs.BoolVar(&o.version, "version", false, "")
	fs.BoolVar(&o.update, "update", false, "")

	// Options may come before, between and after the targets.
	var specs []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fmt.Fprintf(stdout, usage, buildVersion(), len(services))
				return 0
			}
			return fail("%v. Run portlight -h for the options.", err)
		}
		if fs.NArg() == 0 {
			break
		}
		specs = append(specs, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if o.version {
		fmt.Fprintln(stdout, "portlight", buildVersion())
		if mayAsk(isTerminal(stderr)) {
			notice(stderr, newer())
		}
		return 0
	}
	if o.update {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		if err := selfUpdate(ctx, stdout); err != nil {
			return fail("-update: %v.", err)
		}
		return 0
	}
	if o.input != "" {
		in := stdin
		if o.input != "-" {
			f, err := os.Open(o.input)
			if err != nil {
				return fail("%v", err)
			}
			defer f.Close()
			in = f
		}
		lines := bufio.NewScanner(in)
		for lines.Scan() {
			line, _, _ := strings.Cut(lines.Text(), "#")
			specs = append(specs, strings.FieldsFunc(line, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })...)
		}
		if err := lines.Err(); err != nil {
			return fail("%s: %v", o.input, err)
		}
	}
	if len(specs) == 0 {
		fmt.Fprintf(stderr, usage, buildVersion(), len(services))
		return 2
	}
	if o.rate < 1 || o.conc < 1 || o.timeout <= 0 || o.retries < 0 {
		return fail("-rate, -c and -timeout must be above zero, and -retries zero or more")
	}
	ports, err := parsePorts(o.ports)
	if err != nil {
		return fail("-p: %v", err)
	}
	exclude, err := parsePrefixes(o.exclude)
	if err != nil {
		return fail("%v", err)
	}
	expect, err := loadPolicy(o.allow, o.baseline)
	if err != nil {
		return fail("%v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	lookup, cancel := context.WithTimeout(ctx, 30*time.Second)
	targets, err := expand(lookup, specs, exclude)
	cancel()
	if err != nil {
		return fail("%v", err)
	}
	if len(targets) == 0 {
		return fail("nothing to scan: every address is excluded")
	}

	var (
		mu      sync.Mutex
		results []Result
		counts  = map[string]int{}
		done    atomic.Uint64
	)
	total := uint64(len(targets)) * uint64(len(ports))
	live := !o.quiet && isTerminal(stderr)
	hint := make(chan string, 1) // a newer version, if there is one: looked up while the scan runs
	if mayAsk(live) {
		go func() { hint <- newer() }()
	} else {
		hint <- ""
	}
	emit := func(r Result) {
		done.Add(1)
		mu.Lock()
		defer mu.Unlock()
		counts[r.State]++
		if r.State == "open" {
			r.Unexpected = expect.active && !expect.allows(r)
			if live {
				fmt.Fprintf(stderr, "\r\033[K+ %s %s%s\n", hostport(r), r.Service, where(r))
			}
		}
		if r.State == "open" || o.all {
			results = append(results, r)
		}
	}
	finished, cleared := make(chan struct{}), make(chan struct{})
	go func() { // the progress line, on a terminal only
		defer close(cleared)
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		for live {
			select {
			case <-finished:
				fmt.Fprint(stderr, "\r\033[K")
				return
			case <-tick.C:
				mu.Lock()
				fmt.Fprintf(stderr, "\r\033[K%d of %d probes, %d open", done.Load(), total, counts["open"])
				mu.Unlock()
			}
		}
	}()
	start := time.Now()
	scanner{timeout: o.timeout, retries: o.retries, rate: o.rate, conc: o.conc, banner: o.banner}.run(ctx, targets, ports, rand.Uint64(), emit)
	elapsed := fmt.Sprintf("%.1f s", time.Since(start).Seconds())
	close(finished)
	<-cleared
	interrupted := ctx.Err() != nil

	sort.Slice(results, func(i, j int) bool { return before(results[i], results[j]) })
	var open, unexpected []Result
	for _, r := range results {
		if r.State == "open" {
			open = append(open, r)
			if r.Unexpected {
				unexpected = append(unexpected, r)
			}
		}
	}
	gone := expect.gone(open, targets, ports)
	tally := count(int(done.Load()), "probe", "probes")
	if interrupted {
		tally = fmt.Sprintf("Interrupted after %d of %d probes", done.Load(), total)
	}
	tally += fmt.Sprintf(" (%s, %s each) in %s: %d open, %d closed, %d filtered",
		count(len(targets), "address", "addresses"), count(len(ports), "port", "ports"), elapsed,
		counts["open"], counts["closed"], counts["filtered"])

	if o.out != "" {
		f, err := os.Create(o.out)
		if err != nil {
			return fail("%v", err)
		}
		buf := bufio.NewWriter(f)
		writeJSON(buf, results)
		err = buf.Flush() // a full disk must not leave half a report behind an exit code of 0
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fail("-o: %v", err)
		}
	}
	if o.summary != "" {
		f, err := os.OpenFile(o.summary, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return fail("%v", err)
		}
		markdown(f, open, unexpected, gone, expect.active, tally)
		if err := f.Close(); err != nil {
			return fail("%v", err)
		}
	}
	if o.json {
		writeJSON(stdout, results)
		fmt.Fprintln(stderr, tally)
	} else {
		table(stdout, open, expect.active)
		fmt.Fprintln(stdout, tally)
		for _, r := range unexpected {
			fmt.Fprintf(stdout, "Unexpected: %s is open%s\n", named(r), where(r))
		}
		for _, r := range gone {
			fmt.Fprintf(stdout, "No longer open: %s\n", named(r))
		}
		if os.Getenv("GITHUB_ACTIONS") == "true" { // annotations on the run page
			for _, r := range unexpected {
				fmt.Fprintf(stdout, "::error title=Unexpected open port::%s is open%s\n", named(r), where(r))
			}
		}
	}
	notice(stderr, <-hint)
	switch {
	case interrupted:
		return 130
	case len(unexpected) > 0:
		return 1
	}
	return 0
}

// before sorts results: named hosts first, by name, then by address and port as numbers.
func before(a, b Result) bool {
	an, bn := a.Host != a.IP, b.Host != b.IP
	if an != bn {
		return an
	}
	if an && a.Host != b.Host {
		return a.Host < b.Host
	}
	if c := a.addr.Compare(b.addr); c != 0 {
		return c < 0
	}
	return a.Port < b.Port
}

func hostport(r Result) string { return net.JoinHostPort(r.Host, strconv.Itoa(r.Port)) }

func named(r Result) string {
	if r.Service == "" {
		return hostport(r)
	}
	return hostport(r) + " (" + r.Service + ")"
}

// where names the address behind a host name. A name can have several addresses, and each one
// is scanned: without the address, two findings on the same port would read the same.
func where(r Result) string {
	if r.IP == "" || r.IP == r.Host {
		return ""
	}
	return " on " + r.IP
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	null, _ := os.Stat(os.DevNull) // a character device as well, with nobody reading
	return err == nil && info.Mode()&os.ModeCharDevice != 0 && !os.SameFile(info, null)
}

func writeJSON(w io.Writer, results []Result) {
	enc := json.NewEncoder(w)
	for _, r := range results {
		enc.Encode(r)
	}
}

// info is the one-line answer of -banner.
func info(r Result) string {
	var parts []string
	if r.TLS != nil {
		t := r.TLS.Version
		if r.TLS.Subject != "" {
			t += ", " + r.TLS.Subject
		}
		if r.TLS.NotAfter != "" {
			t += ", until " + r.TLS.NotAfter
		}
		parts = append(parts, t)
	}
	if r.HTTP != nil {
		parts = append(parts, strings.TrimSpace("HTTP "+strconv.Itoa(r.HTTP.Status)+" "+r.HTTP.Server))
	}
	if r.Banner != "" {
		parts = append(parts, r.Banner)
	}
	return strings.Join(parts, " | ")
}

func targetName(r Result) string {
	if r.Host == r.IP {
		return r.IP
	}
	return r.Host + " (" + r.IP + ")"
}

func table(w io.Writer, open []Result, policy bool) {
	if len(open) == 0 {
		fmt.Fprintln(w, "No open ports.")
		return
	}
	notes, any := make([]string, len(open)), false
	for i, r := range open {
		notes[i] = info(r)
		if policy && r.Unexpected {
			notes[i] = strings.TrimSpace("UNEXPECTED  " + notes[i])
		}
		any = any || notes[i] != ""
	}
	// Every row has the same cells, so the columns line up; the spaces this leaves at the end of
	// a line without a note are cut off afterwards.
	var buf bytes.Buffer
	tw := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "TARGET\tPORT\tSERVICE\tRTT\t%s\n", map[bool]string{true: "INFO"}[any])
	for i, r := range open {
		rtt := time.Duration(r.RTT * float64(time.Millisecond)).Round(100 * time.Microsecond)
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\n", targetName(r), r.Port, r.Service, rtt, notes[i])
	}
	tw.Flush()
	for _, line := range strings.Split(buf.String(), "\n") {
		fmt.Fprintln(w, strings.TrimRight(line, " "))
	}
}

// markdown writes the report for a job summary. Text that came from a scanned host is already
// printable ASCII on one line; here it goes into a code span, where Markdown and HTML mean nothing.
func markdown(w io.Writer, open, unexpected, gone []Result, policy bool, tally string) {
	title := count(len(open), "open port", "open ports")
	if policy {
		title += ", " + strconv.Itoa(len(unexpected)) + " unexpected"
	}
	fmt.Fprintf(w, "### portlight: %s\n\n", title)
	if len(open) > 0 {
		fmt.Fprint(w, "| Target | Port | Service | Info |")
		if policy {
			fmt.Fprint(w, " Expected |")
		}
		fmt.Fprint(w, "\n|---|---|---|---|")
		if policy {
			fmt.Fprint(w, "---|")
		}
		fmt.Fprintln(w)
		for _, r := range open {
			note := info(r)
			if note != "" {
				note = "`" + strings.NewReplacer("`", "'", "|", "/").Replace(note) + "`"
			}
			fmt.Fprintf(w, "| %s | %d | %s | %s |", targetName(r), r.Port, r.Service, note)
			if policy {
				fmt.Fprint(w, map[bool]string{true: " **no** |", false: " yes |"}[r.Unexpected])
			}
			fmt.Fprintln(w)
		}
		fmt.Fprintln(w)
	}
	for _, r := range gone {
		fmt.Fprintf(w, "No longer open: %s\n\n", named(r))
	}
	fmt.Fprintf(w, "%s\n\n", tally)
}

// policy is what -allow and -baseline say may be open.
type policy struct {
	active bool
	ports  map[int]bool      // from -allow: on every target
	base   map[string]Result // from -baseline: this port on this host
}

func loadPolicy(allow, baseline string) (policy, error) {
	p := policy{ports: map[int]bool{}, base: map[string]Result{}}
	if allow != "" {
		p.active = true
		if allow != "none" {
			ports, err := parsePorts(allow)
			if err != nil {
				return p, fmt.Errorf("-allow: %v", err)
			}
			for _, port := range ports {
				p.ports[port] = true
			}
		}
	}
	if baseline != "" {
		p.active = true
		f, err := os.Open(baseline)
		if err != nil {
			return p, fmt.Errorf("-baseline: %v", err)
		}
		defer f.Close()
		lines := bufio.NewScanner(f)
		lines.Buffer(nil, 1<<20)
		for n := 1; lines.Scan(); n++ {
			if len(bytes.TrimSpace(lines.Bytes())) == 0 {
				continue
			}
			var r Result
			if err := json.Unmarshal(lines.Bytes(), &r); err != nil || !validTarget(r.Host) || r.Port < 1 || r.Port > 65535 {
				return p, fmt.Errorf("-baseline: %s, line %d: not a line that portlight -o wrote", baseline, n)
			}
			if r.State == "" || r.State == "open" {
				p.base[hostport(r)] = Result{Host: r.Host, Port: r.Port, Service: services[r.Port]}
			}
		}
		if err := lines.Err(); err != nil {
			return p, fmt.Errorf("-baseline: %v", err)
		}
	}
	return p, nil
}

func (p policy) allows(r Result) bool {
	_, was := p.base[hostport(r)]
	return was || p.ports[r.Port]
}

// gone lists what the baseline had open and this run did not, among the hosts and ports it scanned.
func (p policy) gone(open []Result, targets []target, ports []int) []Result {
	host, port, isOpen := map[string]bool{}, map[int]bool{}, map[string]bool{}
	for _, t := range targets {
		host[t.host] = true
	}
	for _, n := range ports {
		port[n] = true
	}
	for _, r := range open {
		isOpen[hostport(r)] = true
	}
	var out []Result
	for k, r := range p.base {
		if host[r.Host] && port[r.Port] && !isOpen[k] {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return hostport(out[i]) < hostport(out[j]) })
	return out
}
