package listen

import (
	"net"
	"os"
	"regexp"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
)

// Every Plain DNS socket asks for UDPReadBuffer. Without the call a socket keeps
// net.core.rmem_default and the kernel drops a burst before the node reads it.
// Catches the mutant n5-udp-socket-keeps-the-default-buffer.
func TestPlainUDPAsksForItsReadBuffer(t *testing.T) {
	var asked []int
	var local []string
	f := newFixture(t, withTransports(UDP, TCP), func(f *fixture) {
		f.cfg.askBuffer = func(c *net.UDPConn, n int) error {
			asked, local = append(asked, n), append(local, c.LocalAddr().String())
			return c.SetReadBuffer(n)
		}
	})
	a, ok := f.srv.Addr(UDP)
	if !ok {
		t.Fatal("no UDP listener")
	}
	if len(asked) != 1 || asked[0] != UDPReadBuffer || local[0] != a.String() {
		t.Fatalf("buffers asked: %v on %v, want %d once on %v", asked, local, UDPReadBuffer, a)
	}
}

// A kernel that gives less than asked (rmem_max below the request, on a host the
// package's sysctl did not reach) is reported and the listener serves. Catches
// the mutant n5-short-udp-buffer-not-said.
func TestAShortReadBufferIsSaidAndServes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		granted int
		known   bool
		want    int // reports
	}{
		{"short", 212992, true, 1},
		{"as asked", UDPReadBuffer, true, 0},
		{"not readable", 0, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []int
			f := newFixture(t, withTransports(UDP), func(f *fixture) {
				f.cfg.grantedBuffer = func(*net.UDPConn) (int, bool) { return tc.granted, tc.known }
				f.cfg.Observer.ShortBuffer = func(tr Transport, granted, asked int) {
					if tr != UDP || asked != UDPReadBuffer {
						t.Errorf("reported %v asked %d", tr, asked)
					}
					got = append(got, granted)
				}
			})
			if len(got) != tc.want || (tc.want == 1 && got[0] != tc.granted) {
				t.Fatalf("reports %v, want %d", got, tc.want)
			}
			a := f.addr(UDP)
			if _, err := ask(&udpClient{addr: a}, "example.com.", dns.TypeA); err != nil {
				t.Fatalf("the listener does not serve: %v", err)
			}
		})
	}
}

// A query the in-flight cap turns away is reported as a drop and as overload; a
// datagram a step-1 rule drops is a drop only, or a flood of junk would read as a
// node that cannot keep up. Catches the mutant n5-full-query-path-not-counted.
func TestOnlyTheFullQueryPathIsOverload(t *testing.T) {
	var full atomic.Int64
	f := newFixture(t, withTransports(UDP), withSettings(func(s *limits.ListenerSettings) { s.MaxInFlight = 1 }), func(f *fixture) {
		f.cfg.Observer.Overload = func(Transport) { full.Add(1) }
	})
	gate := make(chan struct{})
	f.stub.Gate = gate
	defer close(gate)
	c, err := net.Dial("udp", f.addr(UDP))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	send := func(b []byte) {
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	dropped := func() int {
		f.obs.mu.Lock()
		defer f.obs.mu.Unlock()
		return f.obs.dropped[UDP]
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("no %s: %d dropped, %d overload", what, dropped(), full.Load())
			}
		}
	}
	send([]byte{1, 2, 3}) // shorter than a header
	until("drop of the short datagram", func() bool { return dropped() == 1 })
	if n := full.Load(); n != 0 {
		t.Fatalf("a short datagram counted as overload %d times", n)
	}
	// One of the two takes the only place and waits on the gate.
	for _, name := range []string{"slow-a.example.com.", "slow-b.example.com."} {
		b, err := mkq(name, dns.TypeA).Pack()
		if err != nil {
			t.Fatal(err)
		}
		send(b)
	}
	until("overload drop", func() bool { return full.Load() == 1 && dropped() == 2 })
}

// The size is one the shipped sysctl lets the unit have: SO_RCVBUF is cut to
// net.core.rmem_max, and dns holds no CAP_NET_ADMIN to pass it. Catches the
// mutant n5-udp-buffer-above-rmem-max.
func TestTheUDPBufferFitsTheShippedSysctl(t *testing.T) {
	conf, err := os.ReadFile("../../../packaging/sysctl/60-ctrlz.conf")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^net\.core\.rmem_max\s*=\s*(\d+)`).FindSubmatch(conf)
	if m == nil {
		t.Fatal("no net.core.rmem_max in the sysctl file")
	}
	if ceiling, err := strconv.Atoi(string(m[1])); err != nil || UDPReadBuffer > ceiling {
		t.Fatalf("UDPReadBuffer %d is above rmem_max %s", UDPReadBuffer, m[1])
	}
}

// The queue of a socket is shared by every client and is read before any limit by source, so what fits into it is also how
// long an answer waits under a flood. Catches the mutant n5-udp-buffer-holds-seconds-of-queries.
func TestAFullUDPBufferIsReadWithinHalfASecond(t *testing.T) {
	const (
		charged = 768    // bytes Linux charges for a small datagram
		rate    = 12_000 // datagrams a second that a two-core node reads under a spoofed flood, the low estimate
	)
	if wait := float64(2*UDPReadBuffer/charged) / rate; wait > 0.5 {
		t.Errorf("a full receive buffer is read in %.2f s, want at most 0.5 s", wait)
	}
}
