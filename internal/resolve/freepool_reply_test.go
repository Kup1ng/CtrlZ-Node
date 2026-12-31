package resolve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// NODE-DNS-4: one reply that does not parse, or that costs too much to read, used
// to close the connection and fail every query waiting on it. It fails its own
// query now. Mutations: ReadMsg back in the reader; fail() on a parse error.
func TestFreePoolOneUnreadableReplyFailsOnlyItsQuery(t *testing.T) {
	const bad = "bad.example."
	for name, spoil := range map[string]func(m *dns.Msg){
		"SVCB keys out of order": func(m *dns.Msg) {
			// Priority 1, target the root, then port (3) before alpn (1).
			m.Answer = []dns.RR{&dns.RFC3597{
				Hdr:   dns.RR_Header{Name: bad, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60},
				Rdata: "0001" + "00" + "0003000201bb" + "00010003026832",
			}}
		},
		"names over the budget": func(m *dns.Msg) {
			for range 600 {
				m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: bad, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"x"}})
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			const others = 6
			var mu sync.Mutex
			var held []*dns.Msg
			f := &tcpFake{}
			f.onQuery = func(q *dns.Msg, reply func(*dns.Msg)) {
				mu.Lock()
				defer mu.Unlock()
				held = append(held, q)
				switch {
				case len(held) < others+1:
					return
				case len(held) > others+1: // the query sent afterwards
					reply(answerA(q))
					return
				}
				// The bad reply goes first, while every other query still waits.
				for _, h := range held {
					if h.Question[0].Name == bad {
						m := answerA(h)
						spoil(m)
						reply(m)
					}
				}
				for _, h := range held {
					if h.Question[0].Name != bad {
						reply(answerA(h))
					}
				}
			}
			ap := startTCPFake(t, f)
			var dials atomic.Int32
			s := newConnSlot(func(ctx context.Context) (net.Conn, error) {
				dials.Add(1)
				var d net.Dialer
				return d.DialContext(ctx, "tcp", ap.String())
			}, 3*time.Second, 0)
			defer s.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			names := []string{bad}
			for i := range others {
				names = append(names, fmt.Sprintf("n%d.example.", i))
			}
			var wg sync.WaitGroup
			for _, n := range names {
				wg.Add(1)
				go func() {
					defer wg.Done()
					resp, err := s.exchange(ctx, query(n))
					switch {
					case n == bad:
						if !errors.Is(err, ErrBadReply) {
							t.Errorf("the spoiled query: %v %v, want ErrBadReply", resp, err)
						}
					case err != nil:
						t.Errorf("%s: %v", n, err)
					case resp.Question[0].Name != n:
						t.Errorf("%s got the reply of %s", n, resp.Question[0].Name)
					}
				}()
			}
			wg.Wait()
			if _, err := s.exchange(ctx, query("after.example.")); err != nil {
				t.Fatalf("after the bad reply: %v", err)
			}
			if d := dials.Load(); d != 1 {
				t.Fatalf("%d dials, want the one connection kept", d)
			}
		})
	}
}
