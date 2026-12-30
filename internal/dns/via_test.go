package dns

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// socksStub answers a SOCKS5 CONNECT and then echoes bytes. It records the target.
func socksStub(t *testing.T) (addr string, got chan netip.AddrPort) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got = make(chan netip.AddrPort, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 3+4+4+2)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				ip := netip.AddrFrom4([4]byte(buf[7:11]))
				got <- netip.AddrPortFrom(ip, uint16(buf[11])<<8|uint16(buf[12]))
				_, _ = c.Write([]byte{5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String(), got
}

func viaList(socks string, loc uint32, healthy bool, guard bool) *sock.Msg {
	return &sock.Msg{Type: sock.TypeLocations, Locations: &sock.Locations{Guard: guard, Configs: []sock.LocationConfig{
		{ID: make([]byte, 16), Location: loc, Socks: socks, Exit: make([]byte, 8), Priority: 1, Healthy: healthy, LatencyMS: 10},
	}}}
}

// 8.3: the dial is a SOCKS5 CONNECT to the target through the best healthy config of
// the location, and the connection ends when its SOCKS address leaves the list (4.6).
func TestViaDialsThroughTheBestConfigAndEndsWithItsAddress(t *testing.T) {
	addr, got := socksStub(t)
	v := NewVia()
	target := netip.MustParseAddrPort("192.0.2.9:443")
	if _, err := v.Dial(context.Background(), 5, target); !errors.Is(err, ErrViaNoList) {
		t.Fatalf("no list: %v", err)
	}
	v.OnAgent(viaList(addr, 5, true, true))
	c, err := v.Dial(context.Background(), 5, target)
	if err != nil {
		t.Fatal(err)
	}
	if g := <-got; g != target {
		t.Fatalf("socks target %v", g)
	}
	if v.Open() != 1 {
		t.Fatalf("open %d", v.Open())
	}
	// A list that still holds the address leaves the connection.
	v.OnAgent(viaList(addr, 5, true, true))
	if v.Open() != 1 {
		t.Fatal("connection ended with its address still listed")
	}
	// A list without it ends the connection.
	v.OnAgent(viaList("127.0.0.99:1", 5, true, true))
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("read after the address left the list: %v", err)
	}
	if v.Open() != 0 {
		t.Fatalf("open %d after the end", v.Open())
	}
}

// No healthy config, a guard that is off, and a location that is not on the node fail
// the dial, each its own way; none of them dials.
func TestViaRefusesWithoutAHealthyConfig(t *testing.T) {
	addr, got := socksStub(t)
	v := NewVia()
	target := netip.MustParseAddrPort("192.0.2.9:443")
	v.OnAgent(viaList(addr, 5, false, true))
	if _, err := v.Dial(context.Background(), 5, target); !errors.Is(err, ErrViaNoCfg) {
		t.Fatalf("unhealthy: %v", err)
	}
	v.OnAgent(viaList(addr, 5, true, false))
	if _, err := v.Dial(context.Background(), 5, target); !errors.Is(err, ErrViaNoCfg) {
		t.Fatalf("guard off: %v", err)
	}
	v.OnAgent(viaList(addr, 5, true, true))
	if _, err := v.Dial(context.Background(), 6, target); !errors.Is(err, ErrViaRemoved) {
		t.Fatalf("location removed: %v", err)
	}
	select {
	case g := <-got:
		t.Fatalf("a refused dial reached the socks inbound: %v", g)
	default:
	}
}

// G-NG3-16: a config that the admin moved to another location keeps its SOCKS address, so the
// connection made for the old location must end though its address is still listed.
func TestViaConnectionEndsWhenItsAddressMovesToAnotherLocation(t *testing.T) {
	addr, got := socksStub(t)
	v := NewVia()
	v.OnAgent(viaList(addr, 5, true, true))
	c, err := v.Dial(context.Background(), 5, netip.MustParseAddrPort("192.0.2.9:443"))
	if err != nil {
		t.Fatal(err)
	}
	<-got
	v.OnAgent(viaList(addr, 5, true, true))
	if v.Open() != 1 {
		t.Fatal("an unchanged list ended the connection")
	}
	v.OnAgent(viaList(addr, 8, true, true)) // the same address now serves location 8
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the connection of the old location stayed: %v", err)
	}
	if v.Open() != 0 {
		t.Fatalf("open %d", v.Open())
	}
}
