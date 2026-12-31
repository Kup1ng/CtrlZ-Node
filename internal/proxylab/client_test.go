//go:build linux && ctrlz_xraylab

package proxylab

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

// The clients of the lab. They live in a namespace of their own with one address for each source a
// case needs, ask DNS first over DoT with their Endpoint's own name, and connect to the address they
// are given. No Grant is ever put in by hand.

// Source addresses. scripts/proxy-lab.sh puts each of them on the client namespace.
func accountSrc(i int) string { return fmt.Sprintf("11.91.%d.%d", 1+i/250, 1+i%250) }
func attackSrc(i int) string  { return fmt.Sprintf("11.91.100.%d", 1+i) }

const tenantSrc = "11.91.250.1"

// nsDialer dials from a namespace. Its workers each hold one thread that stays in the namespace,
// so a dial costs no namespace switch of its own. A dial holds its worker until it has connected or
// failed, so a dialer is shared only by dials of one kind: in run 4 of the lab the background load,
// whose dials into the filtered address each took 5 s, stood in front of the case's own for 40 min.
type nsDialer struct {
	jobs chan func()
	// noWorker counts the dials that no worker took in their time, the lab's own fault.
	noWorker atomic.Int64
}

func newNSDialer(ns string, workers int) (*nsDialer, error) {
	d := &nsDialer{jobs: make(chan func())}
	ready := make(chan error, workers)
	for range workers {
		go func() {
			// Never unlocked: the thread ends with the goroutine and never runs other code.
			runtime.LockOSThread()
			fd, err := unix.Open("/run/netns/"+ns, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err == nil {
				err = unix.Setns(fd, unix.CLONE_NEWNET)
				_ = unix.Close(fd)
			}
			ready <- err
			if err != nil {
				return
			}
			for f := range d.jobs {
				f()
			}
		}()
	}
	var errs []error
	for range workers {
		errs = append(errs, <-ready)
	}
	return d, errors.Join(errs...)
}

func (d *nsDialer) close() { close(d.jobs) }

// dial opens a TCP connection from src to addr. The timeout is of the whole dial, the wait for a
// worker in it: a dial that found none answers errNoWorker.
func (d *nsDialer) dial(src, addr string, timeout time.Duration) (net.Conn, error) {
	return d.on(timeout, func(ctx context.Context) (net.Conn, error) {
		dl := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
		return dl.DialContext(ctx, "tcp4", addr)
	})
}

// udp is a UDP socket from src to addr in the namespace.
func (d *nsDialer) udp(src, addr string) (net.Conn, error) {
	return d.on(5*time.Second, func(ctx context.Context) (net.Conn, error) {
		dl := net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(src)}}
		return dl.DialContext(ctx, "udp4", addr)
	})
}

// on has a worker run open, under one context for the wait and for open itself.
func (d *nsDialer) on(timeout time.Duration, open func(context.Context) (net.Conn, error)) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	type result struct {
		c   net.Conn
		err error
	}
	done := make(chan result, 1)
	err := handOver(ctx, d.jobs, func() {
		// A worker that came only as the time ran out would report a timeout of the network.
		if ctx.Err() != nil {
			done <- result{nil, errNoWorker}
			return
		}
		c, err := open(ctx)
		done <- result{c, err}
	})
	if err != nil {
		d.noWorker.Add(1)
		return nil, err
	}
	r := <-done
	if errors.Is(r.err, errNoWorker) {
		d.noWorker.Add(1)
	}
	return r.c, r.err
}

// connectTimedOut says that a dial or an open ended because nothing answered in time. A dial that
// found no worker is not one.
func connectTimedOut(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// ---- DNS over TLS

// dot is one kept DoT connection of a source for one Endpoint, pipelined.
type dot struct {
	conn *tls.Conn
	wmu  sync.Mutex

	mu      sync.Mutex
	pending map[uint16]chan *dns.Msg
	next    uint16
	err     error
}

func dialDoT(d *nsDialer, src string, ep int, roots *x509.CertPool) (*dot, error) {
	raw, err := d.dial(src, dnsIP+":853", 10*time.Second)
	if err != nil {
		return nil, err
	}
	c := tls.Client(raw, &tls.Config{ServerName: rid(ep) + "." + zoneName, RootCAs: roots, MinVersion: tls.VersionTLS12})
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := c.Handshake(); err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	t := &dot{conn: c, pending: map[uint16]chan *dns.Msg{}}
	go t.read()
	return t, nil
}

func (t *dot) read() {
	var h [2]byte
	for {
		if _, err := io.ReadFull(t.conn, h[:]); err != nil {
			t.fail(err)
			return
		}
		b := make([]byte, binary.BigEndian.Uint16(h[:]))
		if _, err := io.ReadFull(t.conn, b); err != nil {
			t.fail(err)
			return
		}
		m := new(dns.Msg)
		if m.Unpack(b) != nil {
			continue
		}
		t.mu.Lock()
		ch := t.pending[m.Id]
		delete(t.pending, m.Id)
		t.mu.Unlock()
		if ch != nil {
			ch <- m
		}
	}
}

func (t *dot) fail(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.err == nil {
		t.err = err
	}
	for id, ch := range t.pending {
		close(ch)
		delete(t.pending, id)
	}
}

// dead says that the connection has ended.
func (t *dot) dead() bool { return t.ended() != nil }

// ended is what ended the connection, nil while it stands.
func (t *dot) ended() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

var errNoReply = errors.New("no DNS reply in time")

// ask sends one A question and returns the first address of the answer.
func (t *dot) ask(name string, timeout time.Duration) (net.IP, time.Duration, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	ch := make(chan *dns.Msg, 1)
	t.mu.Lock()
	if t.err != nil {
		t.mu.Unlock()
		return nil, 0, t.err
	}
	for {
		t.next++
		if _, busy := t.pending[t.next]; !busy {
			break
		}
	}
	m.Id = t.next
	t.pending[m.Id] = ch
	t.mu.Unlock()
	b, err := m.Pack()
	if err != nil {
		return nil, 0, err
	}
	frame := binary.BigEndian.AppendUint16(make([]byte, 0, len(b)+2), uint16(len(b)))
	start := time.Now()
	t.wmu.Lock()
	_, err = t.conn.Write(append(frame, b...))
	t.wmu.Unlock()
	if err != nil {
		return nil, 0, err
	}
	select {
	case r, ok := <-ch:
		rtt := time.Since(start)
		if !ok {
			return nil, rtt, errors.New("the DoT connection closed")
		}
		if r.Rcode != dns.RcodeSuccess {
			return nil, rtt, fmt.Errorf("rcode %s", dns.RcodeToString[r.Rcode])
		}
		for _, rr := range r.Answer {
			if a, ok := rr.(*dns.A); ok {
				return a.A, rtt, nil
			}
		}
		return nil, rtt, errors.New("no address in the answer")
	case <-time.After(timeout):
		t.mu.Lock()
		delete(t.pending, m.Id)
		t.mu.Unlock()
		return nil, timeout, errNoReply
	}
}

func (t *dot) close() { _ = t.conn.Close() }

// ---- the ClientHello

var hellos sync.Map // SNI -> []byte, a template

// The record header (5), the handshake header (4) and the legacy version (2) come before the random.
const randomOffset = 11

// clientHello is a real ClientHello of crypto/tls for sni with a random of its own, as every real
// one has: without it the loop rule of 5.6 would hold all but the first.
func clientHello(sni string) ([]byte, error) {
	v, ok := hellos.Load(sni)
	if !ok {
		a, b := net.Pipe()
		defer b.Close()
		go func() {
			// Never completes: only its first record is wanted.
			_ = tls.Client(a, &tls.Config{ServerName: sni, InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519}}).Handshake()
			_ = a.Close()
		}()
		var h [5]byte
		if _, err := io.ReadFull(b, h[:]); err != nil {
			return nil, err
		}
		rec := make([]byte, int(binary.BigEndian.Uint16(h[3:])))
		if _, err := io.ReadFull(b, rec); err != nil {
			return nil, err
		}
		v, _ = hellos.LoadOrStore(sni, append(h[:], rec...))
	}
	out := append([]byte(nil), v.([]byte)...)
	if _, err := rand.Read(out[randomOffset : randomOffset+32]); err != nil {
		return nil, err
	}
	return out, nil
}

// ---- proxied connections

// openProxied connects to the proxy from src, names sni, waits for the site's first byte and then
// tells the site what to do. The time returned is from the dial to that first byte.
func openProxied(d *nsDialer, src, sni string, cmd byte, timeout time.Duration) (net.Conn, time.Duration, error) {
	start := time.Now()
	c, err := d.dial(src, proxyIP+":443", timeout)
	if err != nil {
		return nil, 0, err
	}
	fail := func(err error) (net.Conn, time.Duration, error) {
		_ = c.Close()
		return nil, time.Since(start), err
	}
	_ = c.SetDeadline(start.Add(timeout))
	hello, err := clientHello(sni)
	if err != nil {
		return fail(err)
	}
	if _, err := c.Write(hello); err != nil {
		return fail(err)
	}
	var reply [helloReplyLen]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		return fail(err)
	}
	took := time.Since(start)
	if !bytes.Equal(reply[:], siteReply()) {
		return fail(errors.New("not the site's reply"))
	}
	if _, err := c.Write([]byte{cmd}); err != nil {
		return fail(err)
	}
	_ = c.SetDeadline(time.Time{})
	return c, took, nil
}

// helloOnly connects and sends a ClientHello, without waiting for anything.
func helloOnly(d *nsDialer, src, sni string) (net.Conn, error) {
	c, err := d.dial(src, proxyIP+":443", 5*time.Second)
	if err != nil {
		return nil, err
	}
	hello, err := clientHello(sni)
	if err == nil {
		_, err = c.Write(hello)
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// waitClosed reads until the other side ends c and reports how long that took, or false when it
// was still open after d.
func waitClosed(c net.Conn, d time.Duration) (time.Duration, bool) {
	start := time.Now()
	_ = c.SetReadDeadline(start.Add(d))
	var b [4096]byte
	for {
		if _, err := c.Read(b[:]); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return d, false
			}
			return time.Since(start), true
		}
	}
}

// parallel runs f(0..n-1) with at most width at once.
func parallel(n, width int, f func(i int)) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, width)
	for i := range n {
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			f(i)
		}()
	}
	wg.Wait()
}

// pacer lets an event through at a fixed rate, without bursts after a stall longer than 100 ms.
type pacer struct {
	mu   sync.Mutex
	gap  time.Duration
	next time.Time
}

func newPacer(perSecond int) *pacer { return &pacer{gap: time.Second / time.Duration(perSecond)} }

func (p *pacer) wait() {
	p.mu.Lock()
	now := time.Now()
	if p.next.Before(now.Add(-100 * time.Millisecond)) {
		p.next = now.Add(-100 * time.Millisecond)
	}
	at := p.next
	p.next = p.next.Add(p.gap)
	p.mu.Unlock()
	if d := time.Until(at); d > 0 {
		time.Sleep(d)
	}
}
