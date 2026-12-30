package resolve

// An upstream may allow fewer streams on a connection than a slot of the free pool
// takes (SC 5.2a). Ports are the lane's range of freepool_test.go.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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
// comes back. (TestFreePoolDoQCheckTriesTheOtherConnection has one connection
// full and the other idle.)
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

// A health check that starts on a DoQ connection whose streams are all taken goes
// on to the other one, which is idle: the upstream is healthy and a miss would be
// answered there.
//
// Mutation: a DoQ slot lets a check wait for a stream as long as its deadline (it
// never leaves the full connection and fails).
func TestFreePoolDoQCheckTriesTheOtherConnection(t *testing.T) {
	cert, roots := testCert(t)
	h := &fewStreamsServer{release: make(chan struct{})}
	p := warmFewStreamsDoQ(t, h, startFewStreamsDoQ(t, h, cert), roots)
	fillStreams(t, h, p.slots[:1])
	// The next call starts on slot 0, the full one.
	p.rr.Store(uint32(len(p.slots) - 1))

	ctx, cancel := context.WithTimeout(asCheck(context.Background()), probeTimeout)
	defer cancel()
	if _, err := p.Exchange(ctx, query("warm-check.example.com")); err != nil {
		t.Fatalf("the check failed beside an idle connection: %v", err)
	}
}

// A health check that has found every connection full keeps its place in a line, so
// misses that come after it cannot take the stream that comes back first. Without
// that a steady flow of misses keeps the check from a server that still answers.
//
// Mutation: a DoQ slot lets a check wait for a stream only as long as a miss does
// (streamWait), so it leaves the line and joins it again behind every later miss.
func TestFreePoolDoQCheckKeepsItsPlaceInTheLine(t *testing.T) {
	cert, roots := testCert(t)
	h := &fewStreamsServer{release: make(chan struct{})}
	p := warmFewStreamsDoQ(t, h, startFewStreamsDoQ(t, h, cert), roots)
	fillStreams(t, h, p.slots)

	checked := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(asCheck(context.Background()), 10*time.Second)
		defer cancel()
		_, err := p.Exchange(ctx, query("warm-check.example.com"))
		checked <- err
	}()
	// Well past the wait of a miss (100 ms): the check has joined its line.
	time.Sleep(500 * time.Millisecond)
	// Later misses, as many on each connection as it has streams.
	queueForStreams(t, p, fewStreams)
	time.Sleep(500 * time.Millisecond)
	// Every stream comes back once. The later misses keep what they get, so only a
	// check that is ahead of them gets one.
	h.open()
	if err := <-checked; err != nil {
		t.Fatalf("the check lost its place to later misses: %v", err)
	}
}

// queueForStreams puts n waiters in the stream line of each connection of p. Each
// stands for a miss that is still waiting: it keeps its place, and the stream it
// gets, until the test ends.
func queueForStreams(t *testing.T, p *FreePool, n int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	for _, sl := range p.slots {
		c := doqConn(sl)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = c.OpenStreamSync(ctx)
			}()
		}
	}
}

func doqConn(sl slot) *quic.Conn {
	s := sl.(*doqSlot)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn
}

// A health check that finds one connection full does not dial for the other one,
// which has lost its connection and cannot get a new one in time: it stands in the
// full one's line, and passes when a stream comes back there. Whichever of the two
// its turn starts on.
//
// Mutations: a check asks the slots in their order, so it waits on the dial; a check
// dials a slot without a connection although another is full.
func TestFreePoolDoQCheckDialsNoneWhileOneIsFull(t *testing.T) {
	for start := 0; start < FreeTLSConns; start++ {
		t.Run(fmt.Sprintf("start on %d", start), func(t *testing.T) {
			cert, roots := testCert(t)
			h := &fewStreamsServer{release: make(chan struct{})}
			p := warmFewStreamsDoQ(t, h, startFewStreamsDoQ(t, h, cert), roots)
			fillStreams(t, h, p.slots[:1])
			hang := make(chan struct{})
			t.Cleanup(func() { close(hang) })
			var dials atomic.Int64
			p.slots[1].(*doqSlot).dialHook = func() { dials.Add(1); <-hang }
			_ = doqConn(p.slots[1]).CloseWithError(doqCodeNoError, "")
			p.rr.Store(uint32(len(p.slots) + start - 1))
			// Past the redial gap since the warm-up, so a dial would be allowed.
			time.Sleep(2 * time.Second / FreeRedialRate)

			checked := make(chan error, 1)
			go func() {
				ctx, cancel := context.WithTimeout(asCheck(context.Background()), 10*time.Second)
				defer cancel()
				_, err := p.Exchange(ctx, query("warm-check.example.com"))
				checked <- err
			}()
			time.Sleep(500 * time.Millisecond)
			h.open()
			if err := <-checked; err != nil {
				t.Fatalf("the check failed beside a full connection: %v", err)
			}
			if n := dials.Load(); n != 0 {
				t.Fatalf("the check dialled %d times", n)
			}
		})
	}
}

// A miss whose connection closes while it waits for a stream goes on to the other
// connection: nothing of it was sent.
//
// Mutation: the error of the closed connection ends the pool's walk.
func TestFreePoolDoQClosedUnderAWaitingMissTriesTheOther(t *testing.T) {
	cert, roots := testCert(t)
	h := &fewStreamsServer{release: make(chan struct{})}
	// A round trip of 1 s, so the close comes well inside the miss's wait.
	p := warmFewStreamsDoQ(t, h, startSlowPath(t, startFewStreamsDoQ(t, h, cert), time.Second), roots)
	fillStreams(t, h, p.slots[:1])
	p.rr.Store(uint32(len(p.slots) - 1))

	missed := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// The server holds every name but a warm one.
		_, err := p.Exchange(ctx, query("warm-miss.example.com"))
		missed <- err
	}()
	time.Sleep(200 * time.Millisecond)
	_ = doqConn(p.slots[0]).CloseWithError(doqCodeNoError, "")
	if err := <-missed; err != nil {
		t.Fatalf("the miss beside an idle connection: %v", err)
	}
}

// A connection that closes while a miss waits on it for a stream is a failure of the
// upstream, not a full pool: "full" answers REFUSED and says nothing against it.
//
// Mutation: every error of the miss's wait is taken for a full slot.
func TestFreePoolDoQClosedConnectionIsNotFull(t *testing.T) {
	cert, roots := testCert(t)
	h := &fewStreamsServer{release: make(chan struct{})}
	// A round trip of 1 s, so the miss waits over two seconds for its stream and the
	// close comes well inside that.
	p := warmFewStreamsDoQ(t, h, startSlowPath(t, startFewStreamsDoQ(t, h, cert), time.Second), roots)
	fillStreams(t, h, p.slots[:1])

	waited := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := p.slots[0].exchange(ctx, qn(0))
		waited <- err
	}()
	time.Sleep(200 * time.Millisecond)
	_ = doqConn(p.slots[0]).CloseWithError(doqCodeNoError, "")
	if err := <-waited; err == nil || errors.Is(err, errSlotFull) {
		t.Fatalf("the miss on a closed connection: %v, want the connection's error", err)
	}
}

// A miss waits for a stream no more than half of what is left of its deadline on a
// connection, so it is turned away as "full" before the deadline however far the
// upstream is. With a 1 s round trip the uncapped wait is over 2 s on each.
//
// Mutation: streamWait drops min(wait, time.Until(dl)/2) (the miss runs into its
// deadline and counts against the upstream).
func TestFreePoolDoQStreamWaitIsCappedByTheDeadline(t *testing.T) {
	cert, roots := testCert(t)
	h := &fewStreamsServer{release: make(chan struct{})}
	p := warmFewStreamsDoQ(t, h, startSlowPath(t, startFewStreamsDoQ(t, h, cert), time.Second), roots)
	fillStreams(t, h, p.slots)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := p.Exchange(ctx, qn(0))
	if !errors.Is(err, ErrFreePoolFull) || ctx.Err() != nil {
		t.Fatalf("the miss: %v (deadline passed: %v), want %v before the deadline", err, ctx.Err() != nil, ErrFreePoolFull)
	}
}

// warmFewStreamsDoQ is a pool against the server at port, each slot with its
// connection, its round trip measured and the server's stream limit read.
func warmFewStreamsDoQ(t *testing.T, h *fewStreamsServer, port int, roots *x509.CertPool) *FreePool {
	t.Helper()
	p, err := NewFreePool(Config{Kind: commonv1.UpstreamKind_UPSTREAM_KIND_DOQ, Address: fmt.Sprintf("%s:%d", testHost, port),
		BootstrapIP: netip.MustParseAddr("127.0.0.1"), RootCAs: roots, Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	// The held queries are let go first, so none is left waiting on a closed pool.
	t.Cleanup(func() { h.open(); _ = p.Close() })
	for i, sl := range p.slots {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, err := sl.exchange(ctx, query(fmt.Sprintf("warm%d.example.com", i)))
		cancel()
		if err != nil {
			t.Fatalf("warming slot %d: %v", i, err)
		}
	}
	return p
}

// fillStreams takes every stream the server allows on each of slots, and returns
// once the server holds them all.
func fillStreams(t *testing.T, h *fewStreamsServer, slots []slot) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	var wg sync.WaitGroup
	t.Cleanup(func() { h.open(); wg.Wait(); cancel() })
	for _, sl := range slots {
		for i := 0; i < fewStreams; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// The stream of the warm-up may not have come back yet: asked again until
				// the slot gives one.
				for {
					if _, err := sl.exchange(ctx, qn(i)); !errors.Is(err, errSlotFull) {
						return
					}
				}
			}()
		}
	}
	want := int64(fewStreams * len(slots))
	for deadline := time.Now().Add(15 * time.Second); h.held.Load() < want; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the server holds %d streams, want %d", h.held.Load(), want)
		}
	}
}
