package resolve

// An upstream may allow fewer streams on a connection than a slot of the free pool
// takes (SC 5.2a). Ports are the lane's range of freepool_test.go.

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
)

const fewStreams = 16

// fewStreamsServer answers a name that starts with "warm" at once and holds every
// other query until it is released.
type fewStreamsServer struct {
	held    atomic.Int64
	release chan struct{}
	once    sync.Once
}

func (h *fewStreamsServer) answer(raw []byte) []byte {
	req := new(dns.Msg)
	if req.Unpack(raw) != nil {
		return nil
	}
	if !strings.HasPrefix(req.Question[0].Name, "warm") {
		h.held.Add(1)
		<-h.release
	}
	out, _ := answerA(req).Pack()
	return out
}

func (h *fewStreamsServer) open() { h.once.Do(func() { close(h.release) }) }

func (h *fewStreamsServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 65535))
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(h.answer(raw))
}

func startFewStreamsDoH(t *testing.T, h *fewStreamsServer, cert tls.Certificate) int {
	t.Helper()
	ln, port := freeListen(t, func(a string) (net.Listener, error) { return net.Listen("tcp", a) })
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: h,
		HTTP2:     &http.HTTP2Config{MaxConcurrentStreams: fewStreams},
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { h.open(); _ = srv.Close() })
	return port
}

func startFewStreamsDoQ(t *testing.T, h *fewStreamsServer, cert tls.Certificate) int {
	t.Helper()
	ln, port := freeListen(t, func(a string) (*quic.Listener, error) {
		return quic.ListenAddr(a, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13},
			&quic.Config{MaxIdleTimeout: 30 * time.Second, MaxIncomingStreams: fewStreams})
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { h.open(); cancel(); _ = ln.Close() })
	stream := func(st *quic.Stream) {
		var l [2]byte
		if _, err := io.ReadFull(st, l[:]); err != nil {
			return
		}
		buf := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(st, buf); err != nil {
			return
		}
		// The stream counts against the limit until the client's FIN is read too.
		_, _ = io.Copy(io.Discard, st)
		out := h.answer(buf)
		_, _ = st.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
		_ = st.Close()
	}
	go func() {
		for {
			c, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				for {
					st, err := c.AcceptStream(ctx)
					if err != nil {
						return
					}
					go stream(st)
				}
			}()
		}
	}()
	return port
}

// An upstream that announces 16 streams takes 16 misses on each of the pool's two
// connections. The next miss finds the pool full, so it is REFUSED (over_miss_cap)
// and says nothing against the upstream; the proof of that is the error, which the
// Router skips, and the mark of the lookup.
//
// A health check that meets the full pool waits for a stream and passes once one
// comes back.
//
// Mutations: the DoH dialer answers errRedial for a slot that holds its connection
// (the excess is a failure of the upstream, SERVFAIL and a kicked check); the DoQ
// slot waits for a stream as long as the query's deadline (the excess is held, then
// fails as the upstream's); a check is turned away like a miss (on DoH it fails
// while the server is healthy).
func TestFreePoolServerWithFewStreamsIsFull(t *testing.T) {
	const held, all = fewStreams * FreeTLSConns, 60
	cert, roots := testCert(t)
	for _, c := range []struct {
		name  string
		kind  commonv1.UpstreamKind
		start func(*testing.T, *fewStreamsServer, tls.Certificate) int
	}{
		{"doh", commonv1.UpstreamKind_UPSTREAM_KIND_DOH, startFewStreamsDoH},
		{"doq", commonv1.UpstreamKind_UPSTREAM_KIND_DOQ, startFewStreamsDoQ},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := &fewStreamsServer{release: make(chan struct{})}
			port := c.start(t, h, cert)
			p, err := NewFreePool(Config{Kind: c.kind, Address: fmt.Sprintf("%s:%d", testHost, port),
				BootstrapIP: netip.MustParseAddr("127.0.0.1"), RootCAs: roots, Timeout: 20 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = p.Close() })
			// Each slot has its connection, and has read what the server announces.
			for i, sl := range p.slots {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				_, err := sl.exchange(ctx, query(fmt.Sprintf("warm%d.example.com", i)))
				cancel()
				if err != nil {
					t.Fatalf("warming slot %d: %v", i, err)
				}
			}

			var ok, full, marked atomic.Int64
			var wg sync.WaitGroup
			for i := 0; i < all; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ctx, mark := WithFullMark(context.Background())
					_, err := p.Exchange(ctx, qn(i))
					if mark.Full() {
						marked.Add(1)
					}
					switch {
					case err == nil:
						ok.Add(1)
					case errors.Is(err, ErrFreePoolFull):
						full.Add(1)
					default:
						t.Errorf("query %d: %v", i, err)
					}
				}()
			}
			// The excess is turned away while the server still holds the others.
			deadline := time.Now().Add(8 * time.Second)
			for (full.Load() < all-held || h.held.Load() < held) && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			gotFull, gotHeld := full.Load(), h.held.Load()
			checked := make(chan error, 1)
			go func() {
				ctx, cancel := context.WithTimeout(asCheck(context.Background()), 10*time.Second)
				defer cancel()
				_, err := p.Exchange(ctx, query("warm-check.example.com"))
				checked <- err
			}()
			var early bool
			var checkErr error
			select {
			case checkErr = <-checked:
				early = true
			case <-time.After(500 * time.Millisecond):
			}
			h.open()
			if !early {
				checkErr = <-checked
			}
			if early || checkErr != nil {
				t.Errorf("the check did not wait for a stream: ended early %v, error %v", early, checkErr)
			}
			wg.Wait()
			if gotFull != all-held || gotHeld != held {
				t.Fatalf("while the server held its streams: %d found the pool full (want %d), %d held (want %d)", gotFull, all-held, gotHeld, held)
			}
			if ok.Load() != held || marked.Load() != all-held || p.Full() != all-held {
				t.Fatalf("answered %d (want %d), marked %d and counted %d (want %d each)", ok.Load(), held, marked.Load(), p.Full(), all-held)
			}
		})
	}
}

// startSlowPath relays datagrams to the server at port and holds each one for half
// of rtt in both directions, in order.
func startSlowPath(t *testing.T, port int, rtt time.Duration) int {
	t.Helper()
	front, frontPort := freeListen(t, func(a string) (*net.UDPConn, error) {
		return net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(a)))
	})
	done := make(chan struct{})
	type datagram struct {
		b   []byte
		due time.Time
	}
	line := func(send func([]byte)) chan<- datagram {
		ch := make(chan datagram, 4096)
		go func() {
			for {
				select {
				case d := <-ch:
					time.Sleep(time.Until(d.due))
					send(d.b)
				case <-done:
					return
				}
			}
		}()
		return ch
	}
	var mu sync.Mutex
	var backs []*net.UDPConn
	t.Cleanup(func() {
		close(done)
		_ = front.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, b := range backs {
			_ = b.Close()
		}
	})
	go func() {
		flows := map[netip.AddrPort]chan<- datagram{}
		buf := make([]byte, 65535)
		for {
			n, from, err := front.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			up := flows[from]
			if up == nil {
				back, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
				if err != nil {
					return
				}
				mu.Lock()
				backs = append(backs, back)
				mu.Unlock()
				up = line(func(b []byte) { _, _ = back.Write(b) })
				flows[from] = up
				down := line(func(b []byte) { _, _ = front.WriteToUDPAddrPort(b, from) })
				go func() {
					buf := make([]byte, 65535)
					for {
						n, err := back.Read(buf)
						if err != nil {
							return
						}
						down <- datagram{append([]byte(nil), buf[:n]...), time.Now().Add(rtt / 2)}
					}
				}()
			}
			up <- datagram{append([]byte(nil), buf[:n]...), time.Now().Add(rtt / 2)}
		}
	}()
	return frontPort
}

// A far upstream that allows few streams and answers at once takes a burst larger
// than its streams: the excess gets the streams the first replies give back, which
// is about two round trips later, and nothing is REFUSED.
//
// Mutation: a DoQ slot waits for a stream a fixed 100 ms, whatever the round trip.
func TestFreePoolFarDoQServerWithFewStreamsAnswersABurst(t *testing.T) {
	const all = fewStreams*FreeTLSConns + 8
	cert, roots := testCert(t)
	h := &fewStreamsServer{release: make(chan struct{})}
	port := startSlowPath(t, startFewStreamsDoQ(t, h, cert), 150*time.Millisecond)
	h.open()
	p, err := NewFreePool(Config{Kind: commonv1.UpstreamKind_UPSTREAM_KIND_DOQ, Address: fmt.Sprintf("%s:%d", testHost, port),
		BootstrapIP: netip.MustParseAddr("127.0.0.1"), RootCAs: roots, Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	// Each slot has its connection and has measured its round trip.
	for i, sl := range p.slots {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, err := sl.exchange(ctx, query(fmt.Sprintf("warm%d.example.com", i)))
		cancel()
		if err != nil {
			t.Fatalf("warming slot %d: %v", i, err)
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < all; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.Exchange(context.Background(), qn(i)); err != nil {
				t.Errorf("query %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
}
