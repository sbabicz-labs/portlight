package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// maxAddrs is the most addresses one run takes. portlight is for the networks you run:
// it is not built to sweep the internet, and it has no option to lift this.
const maxAddrs = 1 << 16

// target is one address to scan, with the name it was given under.
type target struct {
	host string
	ip   netip.Addr
}

// Result is what one probe found. It is also one line of the JSON output.
type Result struct {
	Host       string    `json:"host"`
	IP         string    `json:"ip"`
	Port       int       `json:"port"`
	State      string    `json:"state"` // open, closed (refused) or filtered (no answer)
	Service    string    `json:"service,omitempty"`
	RTT        float64   `json:"rtt_ms,omitempty"`
	Banner     string    `json:"banner,omitempty"`
	TLS        *TLSInfo  `json:"tls,omitempty"`
	HTTP       *HTTPInfo `json:"http,omitempty"`
	Unexpected bool      `json:"unexpected,omitempty"`

	addr netip.Addr // for sorting; not part of the JSON
}

type TLSInfo struct {
	Version  string   `json:"version"`
	Subject  string   `json:"subject,omitempty"`
	Names    []string `json:"names,omitempty"`
	Issuer   string   `json:"issuer,omitempty"`
	NotAfter string   `json:"not_after,omitempty"`
}

type HTTPInfo struct {
	Status int    `json:"status"`
	Server string `json:"server,omitempty"`
}

// expand turns host names, addresses and CIDR ranges into the list of addresses to scan.
func expand(ctx context.Context, specs []string, exclude []netip.Prefix) ([]target, error) {
	var out []target
	seen := map[target]bool{}
	add := func(host string, ip netip.Addr) error {
		ip = ip.Unmap()
		for _, x := range exclude {
			if x.Contains(ip.WithZone("")) { // a prefix never contains an address that has a zone
				return nil
			}
		}
		t := target{host, ip}
		if host == "" {
			t.host = ip.String()
		}
		if seen[t] {
			return nil
		}
		if len(out) == maxAddrs {
			return fmt.Errorf("more than %d addresses in one run: split the range", maxAddrs)
		}
		seen[t] = true
		out = append(out, t)
		return nil
	}
	for _, spec := range specs {
		if pfx, err := netip.ParsePrefix(spec); err == nil {
			// Excluded addresses are walked too: without this, "::/0 -exclude ::/0" would never end.
			if pfx.Addr().BitLen()-pfx.Bits() > 24 {
				return nil, fmt.Errorf("%s: more than %d addresses in one run: split the range", spec, maxAddrs)
			}
			pfx = pfx.Masked()
			for ip := pfx.Addr(); pfx.Contains(ip); ip = ip.Next() {
				if err := add("", ip); err != nil {
					return nil, err
				}
			}
			continue
		}
		if ip, err := netip.ParseAddr(spec); err == nil && validTarget(spec) {
			if err := add("", ip); err != nil {
				return nil, err
			}
			continue
		}
		if !validHost(spec) {
			return nil, fmt.Errorf("%q is not a host name, an IP address or a CIDR range", spec)
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", spec)
		if err != nil {
			return nil, fmt.Errorf("cannot resolve %s: %v", spec, err)
		}
		sort.Slice(ips, func(i, j int) bool { return ips[i].Less(ips[j]) })
		for _, ip := range ips {
			if err := add(spec, ip); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// validHost keeps target names to the characters of DNS names. The names are printed, also into
// CI logs, so nothing that could start a new line or a workflow command gets through.
func validHost(s string) bool {
	if s == "" || len(s) > 253 || s[0] == '-' || s[0] == '.' {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// validTarget reports whether s is a host name or an address that is safe to print. The zone of an
// IPv6 address ("fe80::1%eth0") may be any text as far as the parser cares, so it is held to the
// characters of a name as well.
func validTarget(s string) bool {
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Zone() == "" || validHost(ip.Zone())
	}
	return validHost(s)
}

func parsePrefixes(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' }) {
		if ip, err := netip.ParseAddr(item); err == nil {
			out = append(out, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
		} else if pfx, err := netip.ParsePrefix(item); err == nil {
			out = append(out, pfx.Masked())
		} else {
			return nil, fmt.Errorf("-exclude: %q is not an IP address or a CIDR range", item)
		}
	}
	return out, nil
}

// perm visits the numbers 0..n-1 in a scrambled order without storing them, the way masscan and
// zmap walk their targets: a four-round Feistel network over the next power of four, stepped again
// until it lands below n. A Feistel network is a bijection whatever its round function is, so every
// number comes up exactly once. The order spreads the probes over all hosts instead of sweeping
// one host port by port.
type perm struct{ n, half, mask, key uint64 }

func newPerm(n, key uint64) perm {
	bits := uint64(2)
	for uint64(1)<<bits < n {
		bits += 2
	}
	return perm{n, bits / 2, 1<<(bits/2) - 1, key}
}

func (p perm) at(i uint64) uint64 {
	for {
		l, r := i>>p.half, i&p.mask
		for round := uint64(0); round < 4; round++ {
			l, r = r, l^(mix(r+p.key+round)&p.mask)
		}
		if i = l<<p.half | r; i < p.n {
			return i
		}
	}
}

// mix is the finalizer of MurmurHash3: cheap, and every input bit reaches every output bit.
func mix(x uint64) uint64 {
	x ^= x >> 33
	x *= 0xff51afd7ed558ccd
	x ^= x >> 33
	x *= 0xc4ceb9fe1a85ec53
	return x ^ x>>33
}

// pace sets how fast probes start. It begins at 1000 a second and speeds up while answers come
// back promptly, towards the limit of -rate. As in nmap's congestion control, only an answer (a
// port that is open or closed) speeds it up, so a scan into silence, behind a firewall that
// drops everything, never accelerates. An answer that took about a second, or came only when
// asked again, means a packet was lost on the way: the pace halves. News of a lost packet is a
// second old when it arrives, so the pace never more than doubles in a second.
type pace struct {
	mu       sync.Mutex
	rate     float64 // starts per second, now
	limit    float64
	next     time.Time // when the next probe may start
	grew     time.Time // when the pace last went up
	cutUntil time.Time // one lost packet, one cut
	lastLoss time.Time
}

// resent is how long an answer takes when the operating system had to send the SYN a second
// time: it waits one second before it does.
const resent = 900 * time.Millisecond

func newPace(limit int) *pace {
	return &pace{rate: math.Min(1000, float64(limit)), limit: float64(limit), next: time.Now()}
}

// wait blocks until the next probe may start. After a stall it may catch up by 50 ms worth of
// starts, which also evens out coarse sleep timers, but never by more.
func (p *pace) wait() {
	p.mu.Lock()
	now := time.Now()
	if floor := now.Add(-50 * time.Millisecond); p.next.Before(floor) {
		p.next = floor
	}
	wait := p.next.Sub(now)
	p.next = p.next.Add(time.Duration(float64(time.Second) / p.rate))
	p.mu.Unlock()
	if wait > 0 {
		time.Sleep(wait)
	}
}

// answered is told about every answer: when it came, how long it took, and whether it took a
// second asking.
func (p *pace) answered(now time.Time, rtt time.Duration, again bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if rtt < resent && !again {
		// Each prompt answer buys the time since the last one, at most 50 ms of it, as growth at
		// "double per second". Sparse answers buy little: a mostly silent target stays slow.
		since := math.Min(now.Sub(p.grew).Seconds(), 0.05)
		p.rate, p.grew = math.Min(p.rate*math.Pow(2, since), p.limit), now
		return
	}
	p.lastLoss = now
	if now.After(p.cutUntil) {
		p.rate, p.cutUntil = math.Max(p.rate/2, math.Min(100, p.limit)), now.Add(time.Second)
	}
}

// lossy reports whether a packet was lost in the last 30 seconds. While that is so, silence from a
// port may be a lost packet too, and the port is asked a second time before it is called filtered.
func (p *pace) lossy(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.lastLoss.IsZero() && now.Sub(p.lastLoss) < 30*time.Second
}

type scanner struct {
	timeout time.Duration // how long one connection attempt waits for an answer
	retries int           // further attempts after no answer
	rate    int           // the most new connections per second
	conc    int           // connections open at the same time
	banner  bool          // say what answers on an open port
	pace    *pace
}

// run probes every port of every target and calls emit once per probe, from many goroutines.
func (s scanner) run(ctx context.Context, targets []target, ports []int, key uint64, emit func(Result)) {
	n := uint64(len(targets)) * uint64(len(ports))
	order := newPerm(n, key)
	slots := make(chan struct{}, s.conc)
	s.pace = newPace(s.rate)
	var wg sync.WaitGroup
	for i := uint64(0); i < n && ctx.Err() == nil; i++ {
		j := order.at(i)
		t, port := targets[j/uint64(len(ports))], ports[j%uint64(len(ports))]
		s.pace.wait()
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			// A probe cut short by Ctrl-C got no answer, which is not the same as "filtered": leave it out.
			if r := s.probe(ctx, t, port); r.State != "filtered" || ctx.Err() == nil {
				emit(r)
			}
		}()
	}
	wg.Wait()
}

// connect is a variable so that a test can make a connection fail in a chosen way.
var connect = func(ctx context.Context, timeout time.Duration, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
}

func (s scanner) dial(ctx context.Context, addr string) (net.Conn, error) {
	return connect(ctx, s.timeout, addr)
}

// probe makes one full TCP connection, as any program does: it needs no privileges and no packet
// library. An accepted connection is open, a refused one closed, and no answer is filtered.
func (s scanner) probe(ctx context.Context, t target, port int) Result {
	r := Result{Host: t.host, IP: t.ip.String(), Port: port, State: "filtered", Service: services[port], addr: t.ip}
	addr := netip.AddrPortFrom(t.ip, uint16(port)).String()
	for try, waits := 0, 0; ctx.Err() == nil; {
		start := time.Now()
		conn, err := s.dial(ctx, addr)
		rtt := time.Since(start)
		switch {
		case err == nil:
			r.State, r.RTT = "open", ms(rtt)
			s.pace.answered(time.Now(), rtt, try > 0)
			if s.banner {
				s.identify(ctx, conn, t, port, &r)
			}
			// Reset instead of the four-packet goodbye, as nmap's connect scan does: both ends
			// forget the connection at once and no local port stays busy.
			if tc, ok := conn.(*net.TCPConn); ok {
				tc.SetLinger(0)
			}
			conn.Close()
			return r
		case isErrno(err, syscall.ECONNREFUSED, 10061):
			r.State, r.RTT = "closed", ms(rtt)
			s.pace.answered(time.Now(), rtt, try > 0)
			return r
		case isErrno(err, syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, 10024, 10055),
			isErrno(err, syscall.EADDRNOTAVAIL, 10048) && waits < 20:
			// This machine ran out of sockets or local ports. That says nothing about the target:
			// wait and ask again. The slot stays taken, so the scan slows itself down. Sockets come
			// back when other probes finish, so that wait ends. "No local address" can also mean
			// that this machine cannot reach the address at all, an IPv6 address from a machine
			// with IPv6 switched off: that never changes, so it gets two seconds and no more.
			waits++
			time.Sleep(100 * time.Millisecond)
		case try < s.retries || try == 0 && s.pace.lossy(time.Now()):
			try++
		default:
			return r
		}
	}
	return r
}

// isErrno reports whether err is one of the given system errors. The numbers above 10000 are the
// Windows socket errors for the same conditions; they are no error numbers anywhere else.
func isErrno(err error, codes ...syscall.Errno) bool {
	var e syscall.Errno
	if errors.As(err, &e) {
		for _, c := range codes {
			if e == c {
				return true
			}
		}
	}
	return false
}

func ms(d time.Duration) float64 {
	return float64(d.Round(10*time.Microsecond)) / float64(time.Millisecond)
}

// identify says what answers on an open port. A service that speaks first (SSH, SMTP, FTP, MySQL)
// is taken at its word. A silent one gets a TLS handshake, then one HEAD request, over TLS if that
// worked and in the clear on a second connection if not.
func (s scanner) identify(ctx context.Context, conn net.Conn, t target, port int, r *Result) {
	buf := make([]byte, 1024)
	conn.SetDeadline(time.Now().Add(min(s.timeout, 500*time.Millisecond)))
	if n, _ := conn.Read(buf); n > 0 {
		r.Banner = clean(buf[:n])
		return
	}
	hostport := net.JoinHostPort(t.host, strconv.Itoa(port))
	conn.SetDeadline(time.Now().Add(s.timeout))
	// The certificate is read and reported, not trusted: nothing travels over this connection
	// but the HEAD request. Old protocol versions are accepted so that they can be reported.
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
	if t.host != t.ip.String() {
		cfg.ServerName = t.host
	}
	secure := tls.Client(conn, cfg)
	if secure.HandshakeContext(ctx) == nil {
		state := secure.ConnectionState()
		r.TLS = &TLSInfo{Version: tls.VersionName(state.Version)}
		if len(state.PeerCertificates) > 0 {
			cert := state.PeerCertificates[0]
			r.TLS.Subject, r.TLS.Issuer = clean([]byte(cert.Subject.CommonName)), clean([]byte(cert.Issuer.CommonName))
			r.TLS.NotAfter = cert.NotAfter.UTC().Format("2006-01-02")
			for _, name := range cert.DNSNames[:min(len(cert.DNSNames), 3)] {
				r.TLS.Names = append(r.TLS.Names, clean([]byte(name)))
			}
		}
		r.HTTP, r.Banner = head(secure, hostport, buf)
		return
	}
	plain, err := s.dial(ctx, netip.AddrPortFrom(t.ip, uint16(port)).String())
	if err != nil {
		return
	}
	defer plain.Close()
	plain.SetDeadline(time.Now().Add(s.timeout))
	r.HTTP, r.Banner = head(plain, hostport, buf)
}

// head sends one HEAD request. An HTTP answer gives the status and the Server header; any other
// answer is returned as a banner, because a non-HTTP service often names itself in its complaint.
func head(c net.Conn, hostport string, buf []byte) (*HTTPInfo, string) {
	fmt.Fprintf(c, "HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: portlight\r\nConnection: close\r\n\r\n", hostport)
	n := 0
	for n < len(buf) {
		m, err := c.Read(buf[n:])
		n += m
		if err != nil || bytes.Contains(buf[:n], []byte("\r\n\r\n")) {
			break
		}
	}
	lines := strings.Split(string(buf[:n]), "\n")
	fields := strings.Fields(lines[0])
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return nil, clean(buf[:n])
	}
	info := &HTTPInfo{}
	info.Status, _ = strconv.Atoi(fields[1])
	for _, line := range lines[1:] {
		if name, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "server") {
			info.Server = clean([]byte(strings.TrimSpace(value)))
		}
	}
	return info, ""
}

// defuse breaks what CI systems take for a command wherever it stands in a log line: "##[error]"
// in GitHub Actions, "##vso[task.setvariable ...]" in Azure Pipelines, "##teamcity[...]" in
// TeamCity. All of them need two hash signs in a row.
func defuse(s string) string { return strings.ReplaceAll(s, "##", "#.") }

// clean makes text from a remote service safe to print: its first line, at most 100 characters,
// printable ASCII only, and nothing a CI system reads as a command. Everything a scanned host
// says goes through here before it reaches a terminal, a log or a report.
func clean(b []byte) string {
	b = bytes.TrimLeft(b, "\r\n")
	if i := bytes.IndexAny(b, "\r\n"); i >= 0 {
		b = b[:i]
	}
	b = b[:min(len(b), 100)]
	out := make([]byte, len(b))
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			c = '.'
		}
		out[i] = c
	}
	s := defuse(strings.TrimSpace(string(out)))
	if strings.HasPrefix(s, "::") { // "::error::" is a GitHub Actions command at the start of a line
		s = ":." + s[2:]
	}
	return s
}
