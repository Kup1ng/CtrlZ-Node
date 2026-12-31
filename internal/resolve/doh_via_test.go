package resolve

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// viaFake stands for the SOCKS leg: it records where the upstream asked to go and
// connects to the real test server in its place.
type viaFake struct {
	to    netip.AddrPort
	calls atomic.Int64
	locs  chan uint32
	err   error
}

func (f *viaFake) dial(ctx context.Context, loc uint32, target netip.AddrPort) (net.Conn, error) {
	f.calls.Add(1)
	select {
	case f.locs <- loc:
	default:
	}
	if f.err != nil {
		return nil, f.err
	}
	// The target is what the upstream asked the exit for: it must be the bootstrap
	// address and the upstream's port, never a name.
	if target.Addr() != netip.MustParseAddr("192.0.2.9") || target.Port() != 8443 {
		return nil, errors.New("unexpected target")
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", f.to.String())
}

func viaConfig(t *testing.T, f *viaFake, tlsName string) (Config, func()) {
	t.Helper()
	cert, pool := testCert(t)
	cs := startConnServer(t, cert, 0)
	f.to = cs.addr
	return Config{Kind: commonv1.UpstreamKind_UPSTREAM_KIND_DOH, Address: "named.invalid:8443",
		BootstrapIP: netip.MustParseAddr("192.0.2.9"), TLSName: tlsName, RootCAs: pool,
		Timeout: 2 * time.Second, ViaLocation: 7, Via: f.dial}, func() {}
}

// 8.3: the dial goes to bootstrap_ip and the upstream's port through the location the
// row names, and the TLS name and certificate check stay the client's.
func TestViaDoHDialsTheBootstrapThroughTheLocation(t *testing.T) {
	f := &viaFake{locs: make(chan uint32, 4)}
	cfg, _ := viaConfig(t, f, testHost)
	u, err := NewUpstream(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	mustAnswer(t, u, "example.com")
	if got := <-f.locs; got != 7 {
		t.Fatalf("dialled through location %d, want 7", got)
	}
	if u.BootstrapIP() != netip.MustParseAddr("192.0.2.9") {
		t.Fatalf("bootstrap %v", u.BootstrapIP())
	}
}

func TestViaDoHStillChecksTheCertificateName(t *testing.T) {
	f := &viaFake{locs: make(chan uint32, 4)}
	cfg, _ := viaConfig(t, f, "wrong.resolve.test")
	u, err := NewUpstream(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if _, err := u.Exchange(context.Background(), query("example.com")); err == nil {
		t.Fatal("a certificate for another name was accepted through a location")
	}
}

// No healthy config: the dial fails, and so does the exchange, so the Router fails
// over to the next member.
func TestViaDoHFailsWhenTheDialFails(t *testing.T) {
	f := &viaFake{locs: make(chan uint32, 4), err: errors.New("no healthy config")}
	cfg, _ := viaConfig(t, f, testHost)
	u, err := NewUpstream(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if _, err := u.Exchange(context.Background(), query("example.com")); err == nil {
		t.Fatal("an exchange answered with no dial")
	}
}

// The identified client is bound as the free pool is: ten dials a second with a burst
// of eight, so a flood of misses cannot spend the ports of an exit.
func TestViaDoHDialsAreRateBound(t *testing.T) {
	f := &viaFake{locs: make(chan uint32, 64), err: errors.New("down")}
	cfg, _ := viaConfig(t, f, testHost)
	rawURL, bootstrap, err := upstreamURL(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := newDoHClient(rawURL, bootstrap, cfg.RootCAs, cfg.Timeout)
	if err != nil {
		t.Fatal(err)
	}
	b := newViaDoHRate(c, bootstrap, cfg, time.Hour) // no refill within the test
	defer b.Close()
	for range 40 {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		_, _ = b.Exchange(ctx, query("example.com"))
		cancel()
	}
	if n := f.calls.Load(); n > viaDialBurst {
		t.Fatalf("%d dials with a burst of %d", n, viaDialBurst)
	}
}

// Every other kind stays refused, with or without a dialer.
func TestViaLocationStaysRefusedForOtherKinds(t *testing.T) {
	via := func(context.Context, uint32, netip.AddrPort) (net.Conn, error) { return nil, errors.New("x") }
	for _, k := range []commonv1.UpstreamKind{commonv1.UpstreamKind_UPSTREAM_KIND_UDP, commonv1.UpstreamKind_UPSTREAM_KIND_DOT, commonv1.UpstreamKind_UPSTREAM_KIND_DOQ} {
		_, err := ConfigFromWire(&hubv1.Upstream{Kind: k, Address: "192.0.2.9:853", BootstrapIp: []byte{192, 0, 2, 9}, TimeoutMs: 1500, ViaLocation: 3}, via)
		if !errors.Is(err, ErrViaLocation) {
			t.Fatalf("kind %v: %v", k, err)
		}
		_, err = NewUpstream(Config{Kind: k, Address: "192.0.2.9:853", BootstrapIP: netip.MustParseAddr("192.0.2.9"), Timeout: time.Second, ViaLocation: 3, Via: via})
		if !errors.Is(err, ErrViaLocation) {
			t.Fatalf("NewUpstream kind %v: %v", k, err)
		}
	}
	// doh with no dialer, and the free pool with a dialer, are refused too.
	if _, err := ConfigFromWire(&hubv1.Upstream{Kind: commonv1.UpstreamKind_UPSTREAM_KIND_DOH, Address: "dns.example.net", BootstrapIp: []byte{192, 0, 2, 1}, TimeoutMs: 1500, ViaLocation: 3}, nil); !errors.Is(err, ErrViaLocation) {
		t.Fatalf("doh with no dialer: %v", err)
	}
	cfg, err := ConfigFromWire(&hubv1.Upstream{Kind: commonv1.UpstreamKind_UPSTREAM_KIND_DOH, Address: "dns.example.net:" + strconv.Itoa(443), BootstrapIp: []byte{192, 0, 2, 1}, TimeoutMs: 1500, ViaLocation: 3}, via)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewFreePool(cfg); !errors.Is(err, ErrViaLocation) {
		t.Fatalf("free pool took a via row: %v", err)
	}
}
