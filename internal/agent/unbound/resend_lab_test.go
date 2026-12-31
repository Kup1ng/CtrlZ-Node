//go:build unboundlab

package unbound

// The node's udp client sends a query a second time, same ID and source port,
// when half of its time has passed (internal/resolve/plain.go). What a real
// Unbound does with a repeat of a question it is still working on is Unbound's
// to decide, so it is asked here.

import (
	"context"
	"net"
	"os/user"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/resolve"
)

// resendRelay stands between the client and Unbound. It keeps one socket to
// Unbound, so Unbound sees what one client socket would send it. With lose it
// drops the first datagram; without it, it holds the first until the second
// arrives and passes both at once, so the repeat reaches Unbound while the name
// is not resolved yet, whatever the speed of the machine.
func resendRelay(t *testing.T, to string, lose bool) (addr string, got *atomic.Int32) {
	t.Helper()
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.Dial("udp", to)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = front.Close(); _ = back.Close() })
	got = new(atomic.Int32)
	var client atomic.Value
	go func() {
		var held []byte
		buf := make([]byte, 4096)
		for {
			n, from, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			client.Store(from)
			switch got.Add(1) {
			case 1:
				if !lose {
					held = append([]byte(nil), buf[:n]...)
				}
				continue
			case 2:
				if held != nil {
					_, _ = back.Write(held)
				}
			}
			_, _ = back.Write(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			if to, ok := client.Load().(net.Addr); ok {
				_, _ = front.WriteTo(buf[:n], to)
			}
		}
	}()
	return front.LocalAddr().String(), got
}

// TestResendLab: a real Unbound answers a query that was lost once, and one that
// reaches it twice. Mutations it catches: no resend (the lost query has no
// answer); a resend Unbound cannot answer.
func TestResendLab(t *testing.T) {
	dir := t.TempDir()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	p := labParams(t, Identified, dir, "identified", u.Username)
	zone := zoneOfTheLab()
	zone["lost.example."] = labAnswer{a: []string{"11.0.0.80"}}
	zone["twice.example."] = labAnswer{a: []string{"11.0.0.80"}}
	h := &hostile{zone: zone, seen: map[string]map[string]bool{}, which: func(int) string { return "identified" }}
	h.start(t)
	writeLabTrust(t, dir, rootAddr)
	startUnbound(t, labBinary(t, dir), dir, "identified", p, nil)

	for _, tc := range []struct {
		name, qname string
		lose        bool
	}{
		{"lost", "lost.example.", true},
		{"twice", "twice.example.", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at, got := resendRelay(t, p.Listen.String(), tc.lose)
			up, err := resolve.NewUpstream(resolve.Config{
				Kind: commonv1.UpstreamKind_UPSTREAM_KIND_UDP, Address: at, Timeout: 6 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = up.Close() })
			req := new(dns.Msg)
			req.SetQuestion(tc.qname, dns.TypeA)
			resp, err := up.Exchange(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if a := answerAddrs(resp); len(a) != 1 || a[0].String() != "11.0.0.80" {
				t.Fatalf("answered %v (rcode %s)", a, dns.RcodeToString[resp.Rcode])
			}
			if n := got.Load(); n != 2 {
				t.Fatalf("%d datagrams, want 2", n)
			}
		})
	}
}
