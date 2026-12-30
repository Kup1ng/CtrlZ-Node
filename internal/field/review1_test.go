package field

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// F-r1-1: a PROXY_IP that does not answer must not look like an exit that refused.
func TestExitsNoConnectIsNotBlocked(t *testing.T) {
	f := newFake(t)
	f.redirectNames("exit-ok.example.com")
	c := f.config()
	c.Ports.ProxyTLS = freePort(t)
	c.Ports.ProxyHTTP = freePort(t)
	c.Exits = []ExitProbe{{"good", "loopback", "exit-ok.example.com"}}
	rows := c.RunExits(context.Background())
	if len(rows) != 2 {
		t.Fatalf("%+v", rows)
	}
	for _, r := range rows {
		if r.Result != "no_connect" || r.BytesBack != 0 {
			t.Errorf("row: %+v", r)
		}
	}
}

// F-r1-2: an address the line's resolver made up is never dialled.
func TestReconnectDoesNotDialAnOtherAddress(t *testing.T) {
	f := newFake(t)
	c := f.config()
	l, err := net.Listen("tcp", "127.0.0.77:"+strconv.Itoa(c.Ports.DoH))
	if err != nil {
		t.Skip("127.0.0.77 is not available:", err)
	}
	defer l.Close()
	var dials atomic.Int32
	go func() {
		for {
			cn, err := l.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			cn.Close()
		}
	}()
	c.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.77")}, nil
	}
	got := c.reconnectTick(context.Background(), &Querier{c}, DoH)
	time.Sleep(50 * time.Millisecond)
	if got != "fail:other_address" || dials.Load() != 0 {
		t.Fatalf("%q, %d dials", got, dials.Load())
	}
}

// F-r1-3: a bad --out and a self-matching secret are refused before the run.
func TestPreflight(t *testing.T) {
	f := newFake(t)
	c := f.config()
	if err := c.Preflight(filepath.Join(t.TempDir(), "r.json")); err != nil {
		t.Fatal(err)
	}
	if err := c.Preflight(filepath.Join(t.TempDir(), "missing", "r.json")); err == nil {
		t.Fatal("a missing directory was accepted")
	}
	// an Endpoint whose id is a word every report holds
	c.DoHName = "resolver1.example.org"
	c.Resolvers = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.5:53")}
	if err := c.Preflight(filepath.Join(t.TempDir(), "r.json")); !errors.Is(err, ErrLeak) {
		t.Fatalf("self-matching secret: %v", err)
	}
	c3 := f.config()
	c3.DoHName = "ab-client.example.org"
	for _, s := range c3.Secrets() {
		if s == "ab" {
			t.Fatal("two-letter secret")
		}
	}
}

// F-r1-4: without a Block name the part says so.
func TestProxyBlockNoBlockedName(t *testing.T) {
	f := newFake(t)
	c := f.config()
	c.MarkWait = 20 * time.Millisecond
	rep := c.RunProxyBlock(context.Background(), newMarker(c))
	if len(rep.Notes) != 1 {
		t.Fatalf("notes: %v", rep.Notes)
	}
	c.BlockedName = "blocked.example.com"
	if rep := c.RunProxyBlock(context.Background(), newMarker(c)); len(rep.Notes) != 0 {
		t.Fatalf("notes: %v", rep.Notes)
	}
}
