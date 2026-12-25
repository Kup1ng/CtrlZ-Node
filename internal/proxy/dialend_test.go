package proxy

import (
	"context"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// A connection that is ended as its dial fails must not take the process down, and
// with it every tenant's connections: what the end closes is the leg that was
// dialled, not the result of the function, which a failure sets to nil. One P, so
// the function the end started runs only after dialTarget has returned.
// Mutation: the function given to context.AfterFunc closes the named result.
func TestAnEndAsTheDialFailsDoesNotCrashTheProxy(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	cn := &conn{p: &Proxy{o: Options{DialTarget: func(context.Context, string) (net.Conn, error) {
		leg, far := net.Pipe()
		_ = far.Close() // the first write of the leg fails at once
		return leg, nil
	}}}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tg := sock.Target{Socks: "127.0.0.1:1", Host: "example.com", Port: 443}
	if sc, _, _, err := cn.dialTarget(ctx, tg, []byte("x"), time.Now().Add(time.Second), true); err == nil || sc != nil {
		t.Fatalf("a dead leg dialled: %v", err)
	}
	time.Sleep(20 * time.Millisecond) // lets that function run
}
