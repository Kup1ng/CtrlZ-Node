package proxy

import (
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
)

// 9.1: a move of proxy_bind_ip opens the new listeners and then closes the old ones,
// and a new bind that fails leaves the old ones open with `listening` false, so the
// agent can report proxy_failed and dns stops giving the proxy address.
func TestBindMoveOpensTheNewListenersBeforeClosingTheOld(t *testing.T) {
	var mu sync.Mutex
	var open []net.Listener
	var order []string
	failNew := true
	p, lk := unitProxy(t, Options{Listen: func(addr string) (net.Listener, error) {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasPrefix(addr, "127.0.0.2:") && failNew {
			order = append(order, "fail "+addr)
			return nil, errors.New("cannot bind")
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			open = append(open, ln)
			order = append(order, "open "+addr)
		}
		return ln, err
	}})
	t.Cleanup(p.closeListeners)
	cfg := testConfig()
	p.applyConfig(lk, cfg)
	if !p.Listening() {
		t.Fatal("not listening")
	}
	old := append([]net.Listener(nil), open...)

	// The new address cannot be bound: the old listeners stay, `listening` is false.
	moved := *cfg
	moved.BindIP = "127.0.0.2"
	p.applyConfig(lk, &moved)
	if p.Listening() {
		t.Fatal("listening on an address it could not bind")
	}
	// The old listeners are the ones held, still bound to the old address.
	if len(p.lns) != 2 || p.lnIP != "127.0.0.1" {
		t.Fatalf("a failed move dropped the old listeners: %d at %q", len(p.lns), p.lnIP)
	}

	// The retry succeeds: the new ones are open before the old ones close.
	mu.Lock()
	failNew = false
	n := len(open)
	mu.Unlock()
	p.ensureListening()
	if !p.Listening() {
		t.Fatal("not listening after the retry")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(open) != n+2 {
		t.Fatalf("%d listeners opened by the retry", len(open)-n)
	}
	for _, ln := range old {
		if c, err := net.Dial("tcp", ln.Addr().String()); err == nil {
			_ = c.Close()
			t.Fatal("an old listener is still open after the move")
		}
	}
}

// B10N-r1-1: after a move that failed, the config going back to the old address must
// take the still-open old listeners back. Binding that address again would fail with
// EADDRINUSE (the listeners are our own), leaving listening false for good.
func TestBindMoveBackAfterFailedMoveListensAgain(t *testing.T) {
	var mu sync.Mutex
	binds := map[string]int{}
	p, lk := unitProxy(t, Options{Listen: func(addr string) (net.Listener, error) {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasPrefix(addr, "127.0.0.2:") {
			return nil, errors.New("cannot bind")
		}
		// A second bind of the old address while its listeners are open is what the
		// kernel refuses without reuse-port.
		if binds[addr] > 0 {
			return nil, errors.New("address in use")
		}
		binds[addr]++
		return net.Listen("tcp", "127.0.0.1:0")
	}})
	t.Cleanup(p.closeListeners)
	cfg := testConfig()
	p.applyConfig(lk, cfg)
	if !p.Listening() {
		t.Fatal("not listening")
	}
	moved := *cfg
	moved.BindIP = "127.0.0.2"
	p.applyConfig(lk, &moved)
	if p.Listening() {
		t.Fatal("listening on an address it could not bind")
	}
	back := *cfg
	p.applyConfig(lk, &back)
	if !p.Listening() {
		t.Fatal("not listening after the config went back to the address still held")
	}
}
