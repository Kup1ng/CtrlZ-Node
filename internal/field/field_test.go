package field

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// ---- arguments and list files ----

func TestParseNames(t *testing.T) {
	in := "\xef\xbb\xbf# a comment\nExample.COM\n\ninstagram.com # trailing\nexample.com\nwww.twitter.com.\n"
	got, trunc, err := ParseNames(strings.NewReader(in), 0)
	if err != nil || trunc {
		t.Fatal(err, trunc)
	}
	if strings.Join(got, ",") != "example.com,instagram.com,www.twitter.com" {
		t.Fatalf("names: %v", got)
	}
	got, trunc, _ = ParseNames(strings.NewReader("a.com\nb.com\nc.com\n"), 2)
	if len(got) != 2 || !trunc {
		t.Fatalf("cut: %v %v", got, trunc)
	}
	for _, bad := range []string{"two words\n", "bad name.com\n", "a..com\n", "-" + strings.Repeat("a", 70) + ".com\n", "http://x.com\n"} {
		if _, _, err := ParseNames(strings.NewReader(bad), 0); err == nil {
			t.Errorf("accepted %q", bad)
		} else if strings.Contains(err.Error(), "x.com") || strings.Contains(err.Error(), "bad") {
			t.Errorf("the error repeats the line: %v", err)
		}
	}
}

func TestParseExits(t *testing.T) {
	got, err := ParseExits(strings.NewReader("# configs\nnl-1 loopback Lo.Test.example.org\nde-2   metadata   md.test.example.org\n"))
	if err != nil || len(got) != 2 || got[0] != (ExitProbe{"nl-1", "loopback", "lo.test.example.org"}) || got[1].Kind != "metadata" {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"a loopback\n", "a other x.com\n", "a loopback bad name\n", strings.Repeat("x", 50) + " loopback x.com\n"} {
		if _, err := ParseExits(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestParseArgs(t *testing.T) {
	dir := t.TempDir()
	write := func(n, s string) string {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	names := write("names.txt", "a.example.com\nb.example.com\n")
	exits := write("exits.txt", "cfg1 loopback lo.example.com\n")
	base := []string{"--dns-ip", "192.0.2.10", "--proxy-ip", "192.0.2.11", "--name", "Id1.dns.Example.org", "--names", names, "--exit-list", exits}

	c, err := ParseArgs(base, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if c.DoHName != "id1.dns.example.org" || c.DoTName != c.DoHName || c.DoQName != c.DoHName || c.DoHPath != "/dns-query" || len(c.Names) != 2 || len(c.Exits) != 1 {
		t.Fatalf("%+v", c)
	}
	if !c.Parts[PartSNI] || !c.Parts[PartCGNAT] || c.Timeout != DefaultTimeout || c.HostTTL != 30 || len(c.InjectionNames) != 4 {
		t.Fatalf("defaults: %+v", c)
	}

	c, err = ParseArgs(append([]string{"--free-ip", "192.0.2.12", "--fallback-ip", "192.0.2.13", "--doh-name", "h.example.org", "--doh-path", "/x/y",
		"--resolver", "198.51.100.1", "--resolver", "198.51.100.2:5353", "--parts", "reach, injection", "--line", "mci"}, base...), nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !c.FreeIP.IsValid() || !c.FallbackIP.IsValid() || c.DoHName != "h.example.org" || c.DoTName != "id1.dns.example.org" || c.DoHPath != "/x/y" ||
		len(c.Resolvers) != 2 || c.Resolvers[0].Port() != 53 || c.Resolvers[1].Port() != 5353 || len(c.Parts) != 2 || c.Line != "mci" {
		t.Fatalf("%+v", c)
	}

	bad := map[string][]string{
		"no addresses":   {"--name", "x.example.org"},
		"same address":   {"--dns-ip", "192.0.2.1", "--proxy-ip", "192.0.2.1", "--name", "x.example.org", "--parts", "reach"},
		"no name":        {"--dns-ip", "192.0.2.1", "--proxy-ip", "192.0.2.2", "--parts", "reach"},
		"bad address":    {"--dns-ip", "999.1.1.1", "--proxy-ip", "192.0.2.2", "--name", "x.example.org"},
		"bad part":       {"--dns-ip", "192.0.2.1", "--proxy-ip", "192.0.2.2", "--name", "x.example.org", "--parts", "nope"},
		"sni no names":   {"--dns-ip", "192.0.2.1", "--proxy-ip", "192.0.2.2", "--name", "x.example.org", "--parts", "sni"},
		"path no slash":  {"--dns-ip", "192.0.2.1", "--proxy-ip", "192.0.2.2", "--name", "x.example.org", "--parts", "reach", "--doh-path", "x"},
		"missing file":   {"--dns-ip", "192.0.2.1", "--proxy-ip", "192.0.2.2", "--name", "x.example.org", "--names", filepath.Join(dir, "none")},
		"extra argument": append([]string{"stray"}, base...),
		"bad resolver":   append([]string{"--resolver", "nope"}, base...),
	}
	for name, args := range bad {
		_, err := ParseArgs(args, nil, io.Discard)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		for _, secret := range []string{"192.0.2", "x.example.org", dir} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: the error holds an argument value: %v", name, err)
			}
		}
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]error{
		KindOK:       nil,
		KindTimeout:  context.DeadlineExceeded,
		KindReset:    &net.OpError{Op: "read", Err: syscall.ECONNRESET},
		KindRefused:  &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED},
		KindEOF:      io.EOF,
		KindTLSAlert: errors.New("remote error: tls: handshake failure"),
		KindBadReply: errBadReply,
		KindHTTP:     errHTTP,
	}
	for want, err := range cases {
		if got := classify(err); got != want {
			t.Errorf("%s: got %s", want, got)
		}
	}
	// the text of an error never reaches the kind
	if k := classify(errors.New("dial tcp 192.0.2.1:443: weird")); strings.Contains(k, "192") {
		t.Fatal(k)
	}
}

// ---- the report holds nothing it was given ----

func TestMarshalRefusesASecret(t *testing.T) {
	c := &Config{DNSIP: netip.MustParseAddr("192.0.2.10"), ProxyIP: netip.MustParseAddr("192.0.2.11"),
		DoHName: "ab12cd34ef56.dns.example.org", DoTName: "ab12cd34ef56-client.dns.example.org", DoQName: "ab12cd34ef56.dns.example.org",
		DoHPath: "/dns-query/verysecrettoken"}
	sec := c.Secrets()
	for _, want := range []string{"192.0.2.10", "192.0.2.11", "ab12cd34ef56.dns.example.org", "ab12cd34ef56", "ab12cd34ef56-client", "/dns-query/verysecrettoken", "verysecrettoken"} {
		found := false
		for _, s := range sec {
			found = found || s == want
		}
		if !found {
			t.Errorf("not a secret: %s", want)
		}
	}
	for _, line := range []string{"mci 192.0.2.10", "AB12CD34EF56", "x/dns-query/verysecrettoken"} {
		r := &Report{Tool: "ctrlz-field", Line: line}
		if _, err := r.Marshal(sec); !errors.Is(err, ErrLeak) {
			t.Errorf("%q: %v", line, err)
		} else if strings.Contains(err.Error(), "192.0.2") {
			t.Error("the error holds the value")
		}
	}
	if _, err := (&Report{Tool: "ctrlz-field", Line: "mci-tehran"}).Marshal(sec); err != nil {
		t.Fatal(err)
	}
}

func TestReportHoldsNoGivenValue(t *testing.T) {
	f := newFake(t, "site-a.example.com", "site-b.example.com")
	f.redirectNames("site-a.example.com", "site-b.example.com", "exit-ok.example.com", "exit-leak.example.com")
	f.setProxy("site-a.example.com", "ok")
	f.setProxy("exit-leak.example.com", "leak")
	f.inject["twitter.com"] = "10.10.34.34"

	c := f.config()
	c.Names = []string{"site-a.example.com", "site-b.example.com"}
	c.Exits = []ExitProbe{{"cfg-one", "loopback", "exit-ok.example.com"}, {"cfg-two", "metadata", "exit-leak.example.com"}}
	c.InjectionNames = []string{"twitter.com"}
	c.FreeIP = netip.MustParseAddr(fFree)
	c.FallbackIP = netip.MustParseAddr(fFallback)
	c.Resolvers = []netip.AddrPort{netip.AddrPortFrom(c.DNSIP, uint16(f.ports.Plain))}
	c.Line = "test-line"
	c.MarkWait = 0
	c.FailoverLead, c.FailoverDuration = 300*time.Millisecond, 600*time.Millisecond
	f.refusePlain.Store(false)

	rep := Run(context.Background(), c)
	data, err := rep.Marshal(c.Secrets())
	if err != nil {
		t.Fatal(err)
	}
	low := strings.ToLower(string(data))
	for _, s := range []string{fDNS, fProxy, fFree, fFallback, fDoH, fDoT, fDoQ, "ab12cd34ef56", fPath, "tok9z8y7x6w5v4u3", "exit-ok.example.com", "exit-leak.example.com"} {
		if strings.Contains(low, s) {
			t.Errorf("the report holds %q", s)
		}
	}
	var back map[string]any
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"reach", "injection", "sni", "exits", "ttl", "proxy_block", "marks", "claim"} {
		if back[k] == nil {
			t.Errorf("no %s in the report", k)
		}
	}
}

// ---- each part against the fake node ----

func TestReach(t *testing.T) {
	f := newFake(t)
	c := f.config()
	c.FreeIP = netip.MustParseAddr(fFree)
	rows := c.RunReach(context.Background())
	by := map[string]ReachRow{}
	for _, r := range rows {
		by[r.Target+"/"+r.Service+"/"+r.Network] = r
	}
	for _, k := range []string{"dns/plain/udp", "dns/plain/tcp", "dns/doh/tcp", "dns/doh3/udp", "dns/dot/tcp", "dns/doq/udp", "free/plain/udp", "free/plain/tcp", "proxy/http/tcp", "proxy/tls/tcp"} {
		r, ok := by[k]
		if !ok || r.Result != "reached" || !r.Expected || r.Reached != c.Repeat {
			t.Errorf("%s: %+v", k, r)
		}
	}
	// UDP 443 on PROXY_IP is closed on purpose: it must not answer, and that is expected.
	if q := by["proxy/quic/udp"]; q.Reached != 0 || !q.Expected || q.Result != KindTimeout {
		t.Errorf("quic: %+v", q)
	}

	// An unclaimed line: Plain DNS on DNS_IP answers REFUSED, which is not a block.
	f.refusePlain.Store(true)
	rows = c.RunReach(context.Background())
	for _, r := range rows {
		if r.Target == "dns" && r.Service == "plain" && (r.Result != "refused_unclaimed" || !r.Expected) {
			t.Errorf("unclaimed: %+v", r)
		}
		if r.Target == "dns" && r.Service == "doh" && r.Result != "reached" {
			t.Errorf("doh: %+v", r)
		}
		if r.Target == "free" && r.Result != "reached" {
			t.Errorf("free: %+v", r)
		}
	}

	// A path that is down: a dead port shows as a failure kind, not as an address.
	c.Ports.DoT = freePort(t)
	for _, r := range c.RunReach(context.Background()) {
		if r.Service == "dot" && (r.Reached != 0 || r.Expected || r.Result != KindRefused) {
			t.Errorf("dead dot: %+v", r)
		}
	}
}

func TestClaim(t *testing.T) {
	f := newFake(t)
	c := f.config()
	if r := c.checkClaim(context.Background()); r.State != "claimed" {
		t.Fatal(r)
	}
	f.refusePlain.Store(true)
	if r := c.checkClaim(context.Background()); r.State != "unclaimed" {
		t.Fatal(r)
	}
	// With --wait-claim the line is claimed while the tool waits.
	var log bytes.Buffer
	c.Log, c.WaitClaim = &log, 8*time.Second
	go func() { time.Sleep(300 * time.Millisecond); f.refusePlain.Store(false) }()
	if r := c.checkClaim(context.Background()); r.State != "claimed" || r.WaitedS < 4 {
		t.Fatal(r)
	}
	if !strings.Contains(log.String(), "not claimed") {
		t.Fatal(log.String())
	}
}

func TestSNI(t *testing.T) {
	names := []string{"site-a.example.com", "site-b.example.com", "site-c.example.com"}
	f := newFake(t, names...)
	f.redirectNames("site-a.example.com", "site-b.example.com") // site-c is not redirected
	f.setProxy("site-a.example.com", "ok")
	f.setProxy("site-b.example.com", "reset")
	c := f.config()
	c.Names = names

	rep := c.RunSNI(context.Background())
	if rep.Names != 3 || len(rep.Rows) != 3 {
		t.Fatalf("%+v", rep)
	}
	for _, p := range sniProtos {
		a := rep.Rows[0].By[p.Key]
		if a.Query != KindOK || !a.Redirected || a.Whole == nil || a.Split == nil || !a.Whole.TLSOK || !a.Split.TLSOK || !a.Whole.CertOK {
			t.Errorf("%s site-a: %+v whole=%+v split=%+v", p.Key, a, a.Whole, a.Split)
		}
		b := rep.Rows[1].By[p.Key]
		if b.Whole == nil || b.Whole.Outcome != KindReset || b.Split.Outcome != KindReset || b.Whole.FailMs <= 0 && b.Whole.ConnectMs <= 0 {
			t.Errorf("%s site-b: %+v", p.Key, b)
		}
		if cc := rep.Rows[2].By[p.Key]; cc.Skip != "not_redirected" || cc.Whole != nil {
			t.Errorf("%s site-c: %+v", p.Key, cc)
		}
		s := rep.Summary[p.Key]["whole"]
		if s.Probed != 2 || s.TLSOK != 1 || s.Resets != 1 || s.Connect.N < 1 {
			t.Errorf("%s summary: %+v", p.Key, s)
		}
		if sp := rep.Summary[p.Key]["split"]; sp.Probed != 2 || sp.TLSOK != 1 || sp.Resets != 1 {
			t.Errorf("%s split summary: %+v", p.Key, sp)
		}
	}
	// A name with no Grant: the node resets, and no byte comes back.
	if len(rep.NoGrant) != 2*c.Repeat {
		t.Fatalf("no-grant rows: %d", len(rep.NoGrant))
	}
	for _, r := range rep.NoGrant {
		if r.Probe.Outcome != KindReset || r.BytesBack != 0 || r.First != "none" {
			t.Errorf("no grant: %+v", r)
		}
	}
}

func TestSNIUnclaimedAndDeadPath(t *testing.T) {
	var names []string
	for i := 0; i < 14; i++ {
		names = append(names, "site"+strconv.Itoa(i)+".example.com")
	}
	f := newFake(t, names...)
	f.redirectNames(names...)
	c := f.config()
	c.Names = names
	c.Parallel = 1
	c.Ports.DoT = freePort(t) // nothing listens: every DoT question fails

	f.refusePlain.Store(true)
	rep := c.RunSNI(context.Background())
	if rep.Skipped["plain"]["unclaimed"] != len(names) {
		t.Errorf("plain skipped: %v", rep.Skipped)
	}
	if rep.Skipped["dot"]["path_dead"] == 0 || rep.Skipped["dot"]["no_answer"] < deadAfter {
		t.Errorf("dot skipped: %v", rep.Skipped["dot"])
	}
	if rep.Summary["plain"]["whole"].Probed != 0 {
		t.Errorf("an unclaimed line was probed: %+v", rep.Summary["plain"])
	}
}

func TestProbeSplit(t *testing.T) {
	f := newFake(t, "site-a.example.com")
	f.setProxy("site-a.example.com", "ok")
	c := f.config()
	if p, _ := c.ProbeTLS(context.Background(), "site-a.example.com", false); !p.TLSOK || p.Outcome != KindOK {
		t.Fatalf("%+v", p)
	}
	if p, _ := c.ProbeTLS(context.Background(), "site-a.example.com", true); !p.TLSOK {
		t.Fatalf("%+v", p)
	}
	// a node that stays silent is a timeout, and one that sends an alert is an alert
	f.setProxy("site-s.example.com", "silent")
	if p, _ := c.ProbeTLS(context.Background(), "site-s.example.com", false); p.Outcome != KindTimeout {
		t.Fatalf("%+v", p)
	}
	f.setProxy("site-t.example.com", "alert")
	if p, _ := c.ProbeTLS(context.Background(), "site-t.example.com", false); p.Outcome != KindTLSAlert && p.Outcome != KindEOF {
		t.Fatalf("%+v", p)
	}
}

func TestInjection(t *testing.T) {
	f := newFake(t)
	f.inject["twitter.com"] = "10.10.34.35"
	f.inject["private.example.com"] = "10.1.2.3"
	c := f.config()
	c.InjectionNames = []string{"twitter.com", "private.example.com", "clean.example.com"}
	c.FreeIP = netip.MustParseAddr(fFree)
	c.Resolvers = []netip.AddrPort{netip.AddrPortFrom(c.DNSIP, uint16(f.ports.Plain))}
	rep := c.RunInjection(context.Background())

	get := func(path, name string) InjectionRow {
		for _, r := range rep.Rows {
			if r.Path == path && r.Name == name {
				return r
			}
		}
		t.Fatalf("no row %s %s", path, name)
		return InjectionRow{}
	}
	for _, p := range []string{"system", "plain-udp", "plain-tcp", "free-udp", "free-tcp", "doh", "dot", "doq", "doh3", "resolver1"} {
		if r := get(p, "twitter.com"); r.Injected != c.Repeat || r.Failed != 0 {
			t.Errorf("%s twitter: %+v", p, r)
		}
		if r := get(p, "private.example.com"); r.Private != c.Repeat || r.Injected != 0 {
			t.Errorf("%s private: %+v", p, r)
		}
		if r := get(p, "clean.example.com"); r.Injected != 0 || r.Private != 0 || r.Failed != 0 {
			t.Errorf("%s clean: %+v", p, r)
		}
	}
	if len(rep.InjectedPaths) != 10 {
		t.Errorf("injected paths: %v", rep.InjectedPaths)
	}
	// A refused path counts as refused and not as injected.
	f.refusePlain.Store(true)
	c.InjectionNames = []string{"twitter.com"}
	rep = c.RunInjection(context.Background())
	if r := get("plain-udp", "twitter.com"); r.Refused != c.Repeat || r.Injected != 0 {
		t.Errorf("refused: %+v", r)
	}
}

func TestExits(t *testing.T) {
	f := newFake(t)
	f.redirectNames("exit-ok.example.com", "exit-leak.example.com")
	f.setProxy("exit-leak.example.com", "leak")
	c := f.config()
	c.Exits = []ExitProbe{{"good", "loopback", "exit-ok.example.com"}, {"leaky", "metadata", "exit-leak.example.com"}, {"unredirected", "loopback", "other.example.com"}}
	rows := c.RunExits(context.Background())
	if len(rows) != 6 {
		t.Fatalf("%+v", rows)
	}
	for _, r := range rows {
		switch r.Label {
		case "good":
			if r.Result != "blocked" || r.BytesBack != 0 {
				t.Errorf("good: %+v", r)
			}
		case "leaky":
			if r.Result != "byte_back" || r.BytesBack == 0 || r.First == "" {
				t.Errorf("leaky: %+v", r)
			}
		case "unredirected":
			if r.Result != "not_redirected" {
				t.Errorf("unredirected: %+v", r)
			}
		}
	}
	if rows[1].Port != c.Ports.ProxyHTTP || rows[3].First != "http" {
		t.Errorf("http row: %+v %+v", rows[1], rows[3])
	}
}

// resolverWith is a plain resolver of "the line" that hands out a raised TTL.
func resolverWith(t *testing.T, ttl uint32, ip string) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.9:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(m)
		r.Answer = append(r.Answer, &dns.A{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP(ip)})
		_ = w.WriteMsg(r)
	})}
	go s.ActivateAndServe()
	t.Cleanup(func() { _ = s.Shutdown() })
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

func TestTTLRaisedByResolver(t *testing.T) {
	f := newFake(t)
	c := f.config()
	c.Resolvers = []netip.AddrPort{resolverWith(t, 300, fDNS), resolverWith(t, 30, fDNS)}
	rep := c.RunTTL(context.Background(), newMarker(c))
	if len(rep.Paths) != 3 || rep.Failover != nil || rep.FailoverN == "" {
		t.Fatalf("%+v", rep)
	}
	by := map[string]TTLPath{}
	for _, p := range rep.Paths {
		by[p.Path] = p
	}
	if p := by["resolver1"]; !p.Raised || p.MaxTTL != 300 || !p.ShowsTTL || len(p.Series) < 2 || p.Series[0].Class != "primary" {
		t.Errorf("resolver1: %+v", p)
	}
	if p := by["resolver2"]; p.Raised || p.MaxTTL != 30 {
		t.Errorf("resolver2: %+v", p)
	}
	if p := by["system"]; p.ShowsTTL || p.Series[0].Class != "primary" || p.Series[0].TTL != -1 {
		t.Errorf("system: %+v", p)
	}
}

// hook calls f for every line the tool logs, so a test can act at a mark the way we
// do over SSH.
type hook func(line string)

func (h hook) Write(p []byte) (int, error) { h(string(p)); return len(p), nil }

func TestFailover(t *testing.T) {
	f := newFake(t)
	c := f.config()
	c.FallbackIP = netip.MustParseAddr(fFallback)
	c.Resolvers = []netip.AddrPort{resolverWith(t, 30, fDNS)}
	var holdLine string
	c.Log = hook(func(l string) {
		if strings.Contains(l, "hold_primary") {
			holdLine = l
			f.held.Store(true)
		}
	})
	c.FailoverDuration = 4 * time.Second
	m := newMarker(c)
	rep := c.RunTTL(context.Background(), m)
	fo := rep.Failover
	if fo == nil || holdLine == "" {
		t.Fatalf("no failover: %+v", rep)
	}
	by := map[string]FailoverClient{}
	for _, cl := range fo.Clients {
		by[cl.Client] = cl
	}
	for _, name := range []string{"resolve-system", "reconnect-doh", "reconnect-dot", "reconnect-doq", "held-doh", "held-dot", "held-doq"} {
		cl, ok := by[name]
		if !ok || len(cl.Runs) == 0 {
			t.Errorf("%s: %+v", name, cl)
			continue
		}
		if cl.Runs[0].FromS >= 0 {
			t.Errorf("%s: the first run does not start before the hold: %+v", name, cl.Runs[0])
		}
	}
	if cl := by["resolve-system"]; cl.FirstFallbackS == nil || *cl.FirstFallbackS > 1.5 {
		t.Errorf("resolve-system: %+v", cl)
	}
	// resolver1 is a cache that never moves: it keeps answering the primary
	if cl := by["resolve-resolver1"]; cl.FirstFallbackS != nil || cl.Runs[len(cl.Runs)-1].Label != "primary" {
		t.Errorf("resolve-resolver1: %+v", cl)
	}
	// a client that re-resolves reaches the fallback
	if cl := by["reconnect-dot"]; cl.FirstFallbackS == nil {
		t.Errorf("reconnect-dot: %+v", cl)
	}
	// a client that holds a connection to the primary notices only when a query fails
	for _, name := range []string{"held-dot", "held-doh", "held-doq"} {
		cl := by[name]
		if cl.FirstFailS == nil || cl.Runs[0].Label != "held_ok" {
			t.Errorf("%s: %+v", name, cl)
		}
	}
	marks := m.all()
	if len(marks) != 2 || marks[0].Phase != "hold_primary" || marks[1].Phase != "release_primary" {
		t.Errorf("marks: %+v", marks)
	}
}

func TestProxyBlock(t *testing.T) {
	f := newFake(t)
	f.redirectNames("blocked.example.com")
	c := f.config()
	c.BlockedName = "blocked.example.com"
	c.MarkWait = 50 * time.Millisecond
	c.Log = hook(func(l string) {
		switch {
		case strings.Contains(l, "drop_proxy_ip"):
			f.proxyClose()
		case strings.Contains(l, "restore_proxy_ip"):
			f.startProxy()
		}
	})
	rep := c.RunProxyBlock(context.Background(), newMarker(c))
	if !rep.ProxyDark || !rep.DNSUnchanged || len(rep.Phases) != 3 {
		t.Fatalf("%+v", rep)
	}
	for _, c := range rep.Phases[0].Proxy {
		if c.Outcome != KindOK {
			t.Errorf("before: %+v", c)
		}
	}
	for _, c := range rep.Phases[1].Proxy {
		if c.Outcome == KindOK {
			t.Errorf("dropped: %+v", c)
		}
	}
	for _, c := range rep.Phases[2].Proxy {
		if c.Outcome != KindOK {
			t.Errorf("restored: %+v", c)
		}
	}
	// the Block answer (PROXY_IP) is the same before and while dropped
	n := 0
	for _, cell := range rep.Phases[1].DNS {
		if cell.Name == "blocked" {
			n++
			if !cell.HasProxyIP || cell.Same == nil || !*cell.Same {
				t.Errorf("blocked cell: %+v", cell)
			}
		}
	}
	if n != 6 {
		t.Errorf("blocked cells: %d", n)
	}
}

func TestMarks(t *testing.T) {
	var log bytes.Buffer
	c := &Config{Log: &log, MarkEnter: true, Stdin: strings.NewReader("\n\n"), Parts: map[string]bool{PartCGNAT: true}}
	m := newMarker(c)
	end := m.Around(context.Background(), PartReach)
	end()
	got := m.all()
	if len(got) != 2 || got[0].Phase != "before" || got[1].Phase != "after" || got[1].N != 2 {
		t.Fatalf("%+v", got)
	}
	if _, err := time.Parse(time.RFC3339Nano, got[0].At); err != nil || !strings.Contains(log.String(), "MARK 1 reach before at ") {
		t.Fatalf("%v %q", err, log.String())
	}
	// without the cgnat part there are no marks around a part
	c.Parts = map[string]bool{PartReach: true}
	m = newMarker(c)
	m.Around(context.Background(), PartReach)()
	if len(m.all()) != 0 {
		t.Fatal("marks without cgnat")
	}
}

func TestWriteFileAndOut(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.json")
	if err := WriteFile(p, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "{}" {
		t.Fatal(string(b))
	}
	if n := DefaultOut(time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)); n != "ctrlz-field-20261203-100000.json" {
		t.Fatal(n)
	}
	if st := statsOf([]float64{3, 1, 2, 10}); st.N != 4 || st.MinMs != 1 || st.MaxMs != 10 {
		t.Fatal(st)
	}
}

// recConn records each Write, to see where a hello is cut.
type recConn struct {
	net.Conn
	writes [][]byte
}

func (r *recConn) Write(p []byte) (int, error) {
	r.writes = append(r.writes, append([]byte(nil), p...))
	return len(p), nil
}

func TestSplitConn(t *testing.T) {
	hello := append(append([]byte{0x16, 3, 1, 0, 40}, bytes.Repeat([]byte{1}, 10)...), []byte("site-a.example.com")...)
	hello = append(hello, bytes.Repeat([]byte{2}, 12)...)
	r := &recConn{}
	s := &splitConn{Conn: r, name: "site-a.example.com", pause: time.Millisecond}
	if n, err := s.Write(hello); err != nil || n != len(hello) {
		t.Fatal(n, err)
	}
	if len(r.writes) != 2 || !bytes.Equal(append(append([]byte(nil), r.writes[0]...), r.writes[1]...), hello) {
		t.Fatalf("writes: %d", len(r.writes))
	}
	// the cut is inside the name: neither piece holds all of it
	if bytes.Contains(r.writes[0], []byte("site-a.example.com")) || bytes.Contains(r.writes[1], []byte("site-a.example.com")) {
		t.Fatal("the name is whole in one piece")
	}
	// later writes go through whole
	_, _ = s.Write([]byte("more"))
	if len(r.writes) != 3 {
		t.Fatal(len(r.writes))
	}
}
