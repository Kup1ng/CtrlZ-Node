package dns

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/cookie"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
)

// plainServer starts the Plain listeners (UDP and TCP) over the real handler on
// loopback, the way the node runs them, with the default limits. It is the
// smallest set that holds every layer a Plain query crosses: accept, the
// connection limits, framing, the step-1 gate, the handler and the reply.
func plainServer(tb testing.TB, w *world) listen.Ports {
	tb.Helper()
	jar, err := cookie.New()
	if err != nil {
		tb.Fatal(err)
	}
	exm := limits.NewExemption()
	exm.SetZones([]names.Name{names.MustString(testZone)})
	set, err := limits.NewSet(limits.Default())
	if err != nil {
		tb.Fatal(err)
	}
	ports := allocPorts(tb)
	srv, err := listen.Start(context.Background(), listen.Config{
		Bind: netip.MustParseAddr("127.0.0.1"), Ports: ports, Handler: w.h, Limits: set, Exempt: exm, Cookies: jar,
		Verify: w.h.Verify(), Transports: []listen.Transport{listen.UDP, listen.TCP},
	})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(srv.Close)
	return ports
}

// BenchmarkPlainTCPQuery is T-374's finding in a form that needs no server: one
// Plain TCP query from a claim address, over connections that stay open, through
// the real listener and handler. The profile of this benchmark is what told where
// the 206 percent of a core went; run it with -cpuprofile and read it with go tool pprof.
func BenchmarkPlainTCPQuery(b *testing.B) {
	w := newWorld(b)
	ports := plainServer(b, w)
	addr := net.JoinHostPort("127.0.0.1", itoa(int(ports.DNS)))
	q := mkq("www.example.com", dns.TypeA, qopt{})
	wire, _ := q.Pack()
	frame := append([]byte{byte(len(wire) >> 8), byte(len(wire))}, wire...)
	b.ReportAllocs()
	b.ResetTimer()
	var wg sync.WaitGroup
	conns := 4
	per := b.N/conns + 1
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := local("127.0.0."+itoa(int(epB))).Dial("tcp", addr)
			if err != nil {
				b.Error(err)
				return
			}
			defer c.Close()
			buf := make([]byte, 4096)
			for n := 0; n < per; n++ {
				_ = c.SetDeadline(time.Now().Add(4 * time.Second))
				if _, err := c.Write(frame); err != nil {
					b.Error(err)
					return
				}
				if _, err := readN(c, buf[:2]); err != nil {
					b.Error(err)
					return
				}
				if _, err := readN(c, buf[:int(buf[0])<<8|int(buf[1])]); err != nil {
					b.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func readN(c net.Conn, p []byte) (int, error) {
	for n := 0; n < len(p); {
		m, err := c.Read(p[n:])
		if err != nil {
			return n, err
		}
		n += m
	}
	return len(p), nil
}

// BenchmarkPlainTCPQueryNewConn is the same query on a new connection each time,
// the shape of a client that does not keep its connection (and of a burst of
// resolvers that each ask once), where the cost of a connection is paid per query.
func BenchmarkPlainTCPQueryNewConn(b *testing.B) {
	w := newWorld(b)
	ports := plainServer(b, w)
	addr := net.JoinHostPort("127.0.0.1", itoa(int(ports.DNS)))
	q := mkq("www.example.com", dns.TypeA, qopt{})
	wire, _ := q.Pack()
	frame := append([]byte{byte(len(wire) >> 8), byte(len(wire))}, wire...)
	b.ReportAllocs()
	b.ResetTimer()
	var wg sync.WaitGroup
	workers := 4
	per := b.N/workers + 1
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 4096)
			for n := 0; n < per; n++ {
				c, err := net.DialTimeout("tcp", addr, 3*time.Second)
				if err != nil {
					b.Error(err)
					return
				}
				_ = c.SetDeadline(time.Now().Add(4 * time.Second))
				if _, err := c.Write(frame); err != nil {
					b.Error(err)
					return
				}
				if _, err := readN(c, buf[:2]); err != nil {
					b.Error(err)
					return
				}
				if _, err := readN(c, buf[:int(buf[0])<<8|int(buf[1])]); err != nil {
					b.Error(err)
					return
				}
				_ = c.Close()
			}
		}()
	}
	wg.Wait()
}

// The query path of an identified query served from the cache has a ceiling on what it
// allocates. The server run of T-374 found the dns process using about 50 times the CPU
// that 2000 queries a second should cost, and the profile of the path on a bench shows
// an allocation-bound cost (the collector's assists and the zeroing of what is
// allocated), so bytes and allocations per query are what the next change must not
// raise. The numbers are the measured cost (31 allocations, 4.5 KiB, on 2026-12-11 after
// the evaluator's per-query name context was cut, T-374 and shared NC; it was 33
// allocations and 9.3 KiB on 2026-12-10) with a margin of a third.
func TestIdentifiedCacheHitAllocationCeiling(t *testing.T) {
	const maxAllocs, maxBytes = 41, 6 << 10
	w := newWorld(t)
	req := &listen.Request{Msg: mkq("www.example.com", dns.TypeA, qopt{}), Transport: listen.DoT, Source: netip.MustParseAddrPort("127.0.0.1:5000"), Validated: true, SNI: rid(epB) + "." + testZone}
	ctx := context.Background()
	if r := w.h.ServeDNS(ctx, req); r.Msg == nil {
		t.Fatal("no reply")
	}
	allocs := testing.AllocsPerRun(200, func() { w.h.ServeDNS(ctx, req) })
	if allocs > maxAllocs {
		t.Errorf("%.0f allocations a query, ceiling %d", allocs, maxAllocs)
	}
	per := minBytesPerCall(func() { w.h.ServeDNS(ctx, req) })
	t.Logf("identified DoT cache hit: %.0f allocations, %d bytes a query", allocs, per)
	if per > maxBytes {
		t.Errorf("%d bytes allocated a query, ceiling %d", per, maxBytes)
	}
}

// An identified query with RD=0 adds no probe of the shared cache beyond what RD=1 has:
// the node does not serve the cache alone for it, a miss is resolved as for RD=1, so
// RD=0 never answers empty where RD=1 would answer. This is all the test pins. It does
// not say that the cache is invisible to a tenant: a hit carries the remaining TTL of
// the stored answer, the key has no tenant (internal/cache), and tenants on one route
// and ECS share an entry, so a tenant can read from the TTL when someone on the node last
// resolved a name, with RD=0 or RD=1 alike. That property of a shared cache is an open
// question for the owner (PERF-r1-8), not something this test asserts away. The free
// path refuses RD=0 outright (SC 5.2a point 2); this pins the identified one.
func TestIdentifiedRD0AddsNoProbeBeyondRD1(t *testing.T) {
	w := newWorld(t)
	ask := func(ep byte, rd bool) *dns.Msg {
		m := mkq("rd0-oracle.example.com", dns.TypeA, qopt{})
		m.RecursionDesired = rd
		r := w.callMsg(qopt{t: listen.DoT, sni: rid(ep) + "." + testZone}, m)
		if r.Msg == nil {
			t.Fatal("no reply")
		}
		return r.Msg
	}
	// An Endpoint asks RD=0 for a name nobody has asked: it is resolved, not answered empty.
	cold := ask(epB, false)
	if w.back.hitCount("rd0-oracle.example.com", dns.TypeA) != 1 {
		t.Fatal("an identified RD=0 miss was not resolved")
	}
	if len(cold.Answer) == 0 {
		t.Fatalf("an identified RD=0 miss got an empty answer, which would tell a miss from a hit: %v", cold)
	}
	// The same Endpoint asks RD=1: a hit, with the answer the RD=0 query got (the same
	// records; the TTL of a hit is lower by its age, which is the property named above).
	warm := ask(epB, true)
	if w.back.hitCount("rd0-oracle.example.com", dns.TypeA) != 1 || len(warm.Answer) != len(cold.Answer) {
		t.Fatalf("the answers of a miss and a hit differ: %v / %v", cold, warm)
	}
}

// minBytesPerCall returns the fewest bytes a call of fn allocates over several windows.
// runtime.MemStats.TotalAlloc counts every goroutine of the test binary, so a stray
// background allocation (a listener, a cache janitor, a logger left by an earlier test)
// lands in a window and raises it. A real regression raises every window, a stray one
// raises few, so the minimum keeps the byte ceiling without the flake (INTN6-r1-1; the
// Panel's NC-r1-1 dropped the same process-wide byte total from shared/policy).
func minBytesPerCall(fn func()) uint64 {
	const windows, n = 5, 200
	best := ^uint64(0)
	for w := 0; w < windows; w++ {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for i := 0; i < n; i++ {
			fn()
		}
		runtime.ReadMemStats(&after)
		if per := (after.TotalAlloc - before.TotalAlloc) / n; per < best {
			best = per
		}
	}
	return best
}

// allocCeiling measures what one call of fn allocates and fails above the ceilings.
func allocCeiling(t *testing.T, name string, maxAllocs float64, maxBytes uint64, fn func()) {
	t.Helper()
	fn()
	allocs := testing.AllocsPerRun(200, fn)
	per := minBytesPerCall(fn)
	t.Logf("%s: %.0f allocations, %d bytes a query", name, allocs, per)
	if allocs > maxAllocs {
		t.Errorf("%s: %.0f allocations a query, ceiling %.0f", name, allocs, maxAllocs)
	}
	if per > maxBytes {
		t.Errorf("%s: %d bytes allocated a query, ceiling %d", name, per, maxBytes)
	}
}

// The Plain paths the DoT ceiling above does not cover, which are the ones the T-374 load
// used: an identified Plain UDP query served from the cache, and a Plain query from a
// source that has no identity, which is REFUSED at the identity step (on DNS_IP the free
// path is not open to it).
// Both have a ceiling on what they allocate, as the DoT hit has (PERF-r1-7).
func TestPlainQueryAllocationCeilings(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	claim := netip.AddrPortFrom(netip.MustParseAddr("127.0.0."+itoa(int(epB))), 5000)
	hit := &listen.Request{Msg: mkq("www.example.com", dns.TypeA, qopt{edns: true}), Transport: listen.UDP, Source: claim, Validated: true}
	if r := w.h.ServeDNS(ctx, hit); r.Msg == nil || len(r.Msg.Answer) == 0 {
		t.Fatalf("an identified Plain UDP query got no answer: %+v", r)
	}
	// Measured on 2026-12-11 after the per-query name context allocation was cut (T-374, shared NC): 33 allocations, 4.8 KiB (it was 35 and 9.7 KiB); the ceiling is a third above.
	allocCeiling(t, "identified Plain UDP hit", 44, 6500, func() { w.h.ServeDNS(ctx, hit) })
	stranger := &listen.Request{Msg: mkq("www.example.com", dns.TypeA, qopt{edns: true}), Transport: listen.UDP, Source: netip.MustParseAddrPort("203.0.113.9:5000")}
	if r := w.h.ServeDNS(ctx, stranger); r.Msg == nil || r.Msg.Rcode != dns.RcodeRefused {
		t.Fatalf("a Plain query from a stranger is not REFUSED: %+v", r)
	}
	// Measured: 10 allocations, 672 bytes.
	allocCeiling(t, "Plain query from a stranger", 14, 900, func() { w.h.ServeDNS(ctx, stranger) })
}
