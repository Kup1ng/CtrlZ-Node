package listen

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
)

// BenchmarkTCPStubQuery is the listener alone: persistent Plain TCP connections and
// a handler that answers at once. What it costs is the cost of the transport layer
// under the query path (framing, the goroutine per query, the write queue, the
// idle and stall bookkeeping), the part that any query pays, whatever the handler
// does with it. Run it with -cpuprofile when the listener changes.
func BenchmarkTCPStubQuery(b *testing.B) {
	f := newFixture(b, withTransports(TCP))
	q := mkq("www.example.org.", dns.TypeA)
	wire, _ := q.Pack()
	frame := append([]byte{byte(len(wire) >> 8), byte(len(wire))}, wire...)
	b.ReportAllocs()
	b.ResetTimer()
	var wg sync.WaitGroup
	const conns = 4
	per := b.N/conns + 1
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", f.addr(TCP))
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
				if _, err := readFull(c, buf[:2]); err != nil {
					b.Error(err)
					return
				}
				if _, err := readFull(c, buf[:int(buf[0])<<8|int(buf[1])]); err != nil {
					b.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func readFull(c net.Conn, p []byte) (int, error) {
	for n := 0; n < len(p); {
		m, err := c.Read(p[n:])
		if err != nil {
			return n, err
		}
		n += m
	}
	return len(p), nil
}

// ---- step 1 of Plain UDP for a query that never reaches the handler

// refusalPath is a UDP listener core driven by hand, one datagram at a time, with the
// per-address bucket of the unproven class already empty. Every packet it is given is
// a query that step 1 stops (TC=1), the shape of a spoofed flood: the datagram is
// unpacked, its cookie checked, the gate asked and a truncated reply packed and sent,
// and nothing past that runs. T-374 found the dns process using far more CPU than a
// query should cost, and this is the path an attacker reaches most cheaply, so the cost
// of it has a ceiling (PERF-r1-2, PERF-r1-7).
type refusalPath struct {
	s    *udpServer
	f    *fixture
	from netip.AddrPort
}

func newRefusalPath(tb testing.TB) *refusalPath {
	tb.Helper()
	// Only the small per-address bucket is tight: one query of burst and a rate that
	// never refills it in a test. The rest of the registry is scaled up out of the way.
	reg := lowered(limits.Default(), "udp-query-addr", func(x *limits.Entry) { x.Rate, x.Burst = 0.0001, 1 })
	f := newFixture(tb, withRegistry(reg), withTransports(TCP))
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { conn.Close() })
	// The replies go to a socket nobody reads: its buffer fills and the kernel drops the
	// rest, which costs the sender nothing, so the send is measured and no reader's
	// allocations are mixed into it.
	sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { sink.Close() })
	c, err := newCore(context.Background(), &f.cfg, UDP)
	if err != nil {
		tb.Fatal(err)
	}
	p := &refusalPath{s: newUDP(c, conn), f: f, from: sink.LocalAddr().(*net.UDPAddr).AddrPort()}
	// The first query of this source spends the burst and is served; wait for its handler
	// goroutine to finish so it does not run inside a measurement.
	p.s.packet(p.wire(""), p.from)
	deadline := time.Now().Add(5 * time.Second)
	for p.s.inflight.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	return p
}

// wire is a query for an ordinary name with the COOKIE option value ck (none when empty).
func (p *refusalPath) wire(ck string) []byte {
	b, err := cookieQuery(ck).Pack()
	if err != nil {
		panic(err)
	}
	return b
}

// stopped is the number of queries the UDP limits have stopped so far.
func (p *refusalPath) stopped() int {
	p.f.obs.mu.Lock()
	defer p.f.obs.mu.Unlock()
	return p.f.obs.stopped[UDP]
}

// garbageCookie is a COOKIE value of the right shape and the node's version and time,
// with a hash it did not make, so the check goes as far as the hash.
func garbageCookie() string {
	sc := make([]byte, 16)
	sc[0] = 1
	binary.BigEndian.PutUint32(sc[4:8], uint32(time.Now().Unix()))
	return "0102030405060708" + hex.EncodeToString(sc)
}

// The cost of a query that step 1 turns away has a ceiling, and the replies are TC=1.
// The numbers are the cost measured on 2026-12-10 with a margin of a third; they stop a
// change from raising the cost of the path an attacker reaches most cheaply, and a
// smaller number should lower them. A garbage server cookie costs one hash more than no
// cookie, because the hash decides which bucket the query meets.
func TestStoppedUDPQueryAllocationCeiling(t *testing.T) {
	for _, c := range []struct {
		name         string
		cookie       string
		maxAllocs    float64
		maxBytesEach uint64
	}{
		// Measured: 11 allocations and 584 bytes; 37 and 1784 (the reply carries a fresh
		// cookie); 47 and 2416 (one hash more).
		{"no cookie", "", 15, 800},
		{"client cookie only", "0102030405060708", 50, 2400},
		{"garbage server cookie", garbageCookie(), 63, 3300},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newRefusalPath(t)
			w := p.wire(c.cookie)
			before := p.stopped()
			allocs := testing.AllocsPerRun(200, func() { p.s.packet(w, p.from) })
			if got := p.stopped() - before; got < 200 {
				t.Fatalf("only %d of 201 queries were stopped: the test measures the wrong path", got)
			}
			if allocs > c.maxAllocs {
				t.Errorf("%.0f allocations a stopped query, ceiling %.0f", allocs, c.maxAllocs)
			}
			var m0, m1 runtime.MemStats
			runtime.ReadMemStats(&m0)
			const n = 200
			for i := 0; i < n; i++ {
				p.s.packet(w, p.from)
			}
			runtime.ReadMemStats(&m1)
			if per := (m1.TotalAlloc - m0.TotalAlloc) / n; per > c.maxBytesEach {
				t.Errorf("%d bytes allocated a stopped query, ceiling %d", per, c.maxBytesEach)
			}
			t.Logf("%s: %.0f allocations, %d bytes a stopped query", c.name, allocs, (m1.TotalAlloc-m0.TotalAlloc)/n)
		})
	}
}

// BenchmarkStoppedUDPQuery is the same path as a benchmark, for a profile: the cost
// of one spoofed query that step 1 turns away, without a socket read in it.
func BenchmarkStoppedUDPQuery(b *testing.B) {
	for _, c := range []struct{ name, cookie string }{
		{"no cookie", ""},
		{"garbage server cookie", garbageCookie()},
	} {
		b.Run(c.name, func(b *testing.B) {
			p := newRefusalPath(b)
			w := p.wire(c.cookie)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				p.s.packet(w, p.from)
			}
		})
	}
}
