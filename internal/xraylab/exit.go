//go:build ctrlz_xraylab

package xraylab

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Exit is a location's exit in the lab: a SOCKS5 server on loopback that a config's `socks` outbound dials.
// It records every target it is asked for, so a test can say which exit carried a connection and that the
// target was the address and never a name. A target it has a route for goes to that local address; a name
// that ends in ".lab" goes to the exit's own probe server, which answers 204 as the probe URLs do.
type Exit struct {
	Name string

	ln    net.Listener
	probe net.Listener
	http  *http.Server

	mu     sync.Mutex
	seen   []string
	routes map[string]string
	conns  map[net.Conn]struct{}
	closed bool
	down   bool
}

// NewExit starts an exit and closes it when the test ends.
func NewExit(t testing.TB, name string) *Exit {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	e := &Exit{Name: name, ln: ln, probe: pl, routes: map[string]string{}, conns: map[net.Conn]struct{}{}}
	e.http = &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = e.http.Serve(pl) }()
	go e.accept()
	t.Cleanup(e.Close)
	return e
}

// SetDown makes the exit refuse every new CONNECT while down is true: a provider that is not ready for a
// credential yet, or refuses it. The connections it already carries go on.
func (e *Exit) SetDown(down bool) {
	e.mu.Lock()
	e.down = down
	e.mu.Unlock()
}

// Port is the port of the SOCKS server.
func (e *Exit) Port() int { return e.ln.Addr().(*net.TCPAddr).Port }

// Fragment is a config fragment whose outbound is this exit. The allow list takes the flat form of the
// `socks` outbound, and a different port makes a different fragment, so two exits are two hashes.
func (e *Exit) Fragment() string {
	return fmt.Sprintf(`{"outbounds":[{"protocol":"socks","settings":{"address":"127.0.0.1","port":%d}}]}`, e.Port())
}

// Route sends the connections whose target is target ("192.0.2.9:8443") to the local address to.
func (e *Exit) Route(target, to string) {
	e.mu.Lock()
	e.routes[target] = to
	e.mu.Unlock()
}

// Seen lists every target the exit was asked for, in order.
func (e *Exit) Seen() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.seen...)
}

// Saw reports whether the exit was asked for exactly this target.
func (e *Exit) Saw(target string) bool {
	for _, s := range e.Seen() {
		if s == target {
			return true
		}
	}
	return false
}

// SawHost reports whether the exit was asked for a target with this host, on any port.
func (e *Exit) SawHost(host string) bool {
	for _, s := range e.Seen() {
		if h, _, err := net.SplitHostPort(s); err == nil && h == host {
			return true
		}
	}
	return false
}

// SawContaining reports whether any target holds the text, to prove that a name never reached the exit.
func (e *Exit) SawContaining(text string) bool {
	for _, s := range e.Seen() {
		if strings.Contains(s, text) {
			return true
		}
	}
	return false
}

// Close stops the exit and ends the connections it carries.
func (e *Exit) Close() {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	conns := make([]net.Conn, 0, len(e.conns))
	for c := range e.conns {
		conns = append(conns, c)
	}
	e.mu.Unlock()
	_ = e.ln.Close()
	_ = e.http.Close()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (e *Exit) track(c net.Conn) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return false
	}
	e.conns[c] = struct{}{}
	return true
}

func (e *Exit) untrack(c net.Conn) {
	e.mu.Lock()
	delete(e.conns, c)
	e.mu.Unlock()
}

func (e *Exit) accept() {
	for {
		c, err := e.ln.Accept()
		if err != nil {
			return
		}
		if !e.track(c) {
			_ = c.Close()
			return
		}
		go e.serve(c)
	}
}

// serve answers a SOCKS5 greeting without authentication and one CONNECT, then splices.
func (e *Exit) serve(c net.Conn) {
	defer e.untrack(c)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 5 {
		return
	}
	if _, err := io.CopyN(io.Discard, br, int64(hdr[1])); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil || req[0] != 5 {
		return
	}
	if req[1] != 1 {
		_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 1:
		var a [4]byte
		if _, err := io.ReadFull(br, a[:]); err != nil {
			return
		}
		host = net.IP(a[:]).String()
	case 4:
		var a [16]byte
		if _, err := io.ReadFull(br, a[:]); err != nil {
			return
		}
		host = net.IP(a[:]).String()
	case 3:
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		name := make([]byte, l)
		if _, err := io.ReadFull(br, name); err != nil {
			return
		}
		host = string(name)
	default:
		return
	}
	var p [2]byte
	if _, err := io.ReadFull(br, p[:]); err != nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(p[0])<<8|int(p[1])))
	e.mu.Lock()
	e.seen = append(e.seen, target)
	to, down := e.routes[target], e.down
	e.mu.Unlock()
	if down {
		_, _ = c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0}) // general failure
		return
	}
	if to == "" && strings.HasSuffix(host, ".lab") {
		to = e.probe.Addr().String()
	}
	if to == "" {
		_, _ = c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}) // not allowed by the ruleset
		return
	}
	up, err := net.DialTimeout("tcp", to, 5*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if !e.track(up) {
		_ = up.Close()
		return
	}
	defer e.untrack(up)
	defer up.Close()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, br); halfClose(up); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); halfClose(c); done <- struct{}{} }()
	<-done
	<-done
}

func halfClose(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}
