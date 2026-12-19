package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"sync"
	"testing"
	"time"
)

// The zones of a domain change window. The old zone sorts first on purpose: NodeConfig.zones is
// sorted and marks no current zone, so a prober that takes zones[0] probes the retired zone, and at
// the end of the window a zone the peer no longer serves (T345F, D1).
const (
	oldZone = "dns.example.ir"
	newZone = "dns.zulu.ir"
)

func (p *pki) zoneCert(t *testing.T, z string) tls.Certificate {
	t.Helper()
	return p.leaf(t, time.Now().Add(time.Hour), z, "*."+z, "*.verify."+z)
}

func (p *pki) zoneLeaf(t *testing.T, z string) *node {
	t.Helper()
	return startNode(t, p.zoneCert(t, z))
}

func zonesOf(zs ...string) func(*Config) {
	return func(c *Config) { c.Zones = func() []string { return append([]string(nil), zs...) } }
}

// A peer that holds only one leaf passes through whichever zone it is, and the order of the list
// changes nothing: before T345F the first listed zone decided, so a peer with only the new leaf
// failed whenever the old zone sorted first.
func TestProbePassesThroughEitherLiveZone(t *testing.T) {
	p := newPKI(t)
	onlyOld := p.zoneLeaf(t, oldZone)
	onlyNew := p.zoneLeaf(t, newZone)
	neither := p.zoneLeaf(t, "dns.other.ir")
	orders := map[string][]string{"old first": {oldZone, newZone}, "new first": {newZone, oldZone}}
	for name, zs := range orders {
		t.Run(name, func(t *testing.T) {
			if !prober(p, onlyOld, zonesOf(zs...)).Probe(context.Background(), loop) {
				t.Error("a peer with only the old leaf fails")
			}
			if !prober(p, onlyNew, zonesOf(zs...)).Probe(context.Background(), loop) {
				t.Error("a peer with only the new leaf fails")
			}
			if prober(p, neither, zonesOf(zs...)).Probe(context.Background(), loop) {
				t.Error("a peer with neither zone's leaf passes")
			}
		})
	}
	// One zone is unchanged: it passes through its own leaf and fails through another's.
	if !prober(p, onlyOld, zonesOf(oldZone)).Probe(context.Background(), loop) {
		t.Error("a single zone with its leaf fails")
	}
	if prober(p, onlyOld, zonesOf(newZone)).Probe(context.Background(), loop) {
		t.Error("a single zone passed through another zone's leaf")
	}
	// A leaf of one zone does not pass for the other even with the exact check at work: the chain and
	// the SNI are still verified per zone, so the pass of one zone is never lent to the other.
	if prober(p, onlyOld, zonesOf(newZone, "")).Probe(context.Background(), loop) {
		t.Error("an empty entry made a zone pass")
	}
}

// The two parts of one zone must both pass for that zone: the DoT part of one zone and the DoH part
// of the other do not add up to a pass.
func TestProbeBothPartsMustPassForTheSameZone(t *testing.T) {
	p := newPKI(t)
	// DoT presents the old zone's leaf only, DoH the new zone's.
	n := startNode(t, p.zoneCert(t, oldZone), p.zoneCert(t, newZone))
	if prober(p, n, zonesOf(oldZone, newZone)).Probe(context.Background(), loop) {
		t.Fatal("the DoT part of one zone and the DoH part of the other passed together")
	}
}

// Zones are probed at once: a dead zone costs the round no more than its timeout, and one zone's
// failure does not wait for the other. Run in turn, the four dials could never all be waiting at
// the same time.
func TestProbeZonesRunInParallelWithinTheTimeout(t *testing.T) {
	p := newPKI(t)
	n := p.zoneLeaf(t, newZone)
	var mu sync.Mutex
	arrived := 0
	all := make(chan struct{})
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		arrived++
		if arrived == 4 { // 2 zones, DoT and DoH each
			close(all)
		}
		mu.Unlock()
		select {
		case <-all:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	start := time.Now()
	pr := prober(p, n, zonesOf(oldZone, newZone), func(c *Config) { c.Dial = dial; c.Timeout = time.Second })
	if !pr.Probe(context.Background(), loop) {
		t.Fatal("the peer with the new leaf failed")
	}
	select {
	case <-all:
	default:
		t.Fatal("the four parts of two zones did not run at the same time")
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("the round took %v with a timeout of 1s", d)
	}
}

// A dead address with two zones still ends inside one timeout, not two.
func TestProbeDeadPeerWithTwoZonesEndsWithinOneTimeout(t *testing.T) {
	p := newPKI(t)
	start := time.Now()
	dead := prober(p, &node{dotPort: 1, dohPort: 1}, zonesOf(oldZone, newZone), func(c *Config) { c.Timeout = 500 * time.Millisecond })
	if dead.Probe(context.Background(), loop) || time.Since(start) > 3*time.Second {
		t.Error("a dead peer passed or took too long")
	}
}

// The roots are asked per zone. During a window the two zones can hold different bundles (the new
// one arrives with the next trust pass) or differ in CA mode, and one pool for both made the zone
// that has no bundle there fail. Here the old zone's leaf is signed by a private CA that only the
// old zone's pool holds; the new zone has no bundle, so it falls back to the system roots (nil).
func TestProbeRootsAreChosenPerZone(t *testing.T) {
	p := newPKI(t)
	onlyOld := p.zoneLeaf(t, oldZone)
	var asked []string
	var mu sync.Mutex
	roots := func(z string) *x509.CertPool {
		mu.Lock()
		asked = append(asked, z)
		mu.Unlock()
		if z == oldZone {
			return p.caPEM
		}
		return nil // public-CA mode: the system roots
	}
	// The new zone sorts first, as when its name is alphabetically earlier: a pool taken from the
	// first zone would be nil here and fail the old zone's private-CA leaf.
	for name, zs := range map[string][]string{"new first": {"dns.alpha.ir", oldZone}, "old first": {oldZone, "dns.alpha.ir"}} {
		t.Run(name, func(t *testing.T) {
			pr := prober(p, onlyOld, zonesOf(zs...), func(c *Config) { c.Roots = roots })
			if !pr.Probe(context.Background(), loop) {
				t.Fatal("a peer with only the old zone's private-CA leaf fails")
			}
		})
	}
	mu.Lock()
	defer mu.Unlock()
	seen := map[string]bool{}
	for _, z := range asked {
		seen[z] = true
	}
	if !seen[oldZone] || !seen["dns.alpha.ir"] {
		t.Errorf("roots were asked for %v, want both zones", asked)
	}
	// And a zone whose roots hold another CA does not verify the peer: no pool is lent across zones.
	q := newPKI(t)
	pr := prober(p, onlyOld, zonesOf(oldZone), func(c *Config) { c.Roots = func(string) *x509.CertPool { return q.caPEM } })
	if pr.Probe(context.Background(), loop) {
		t.Error("a pool of another CA verified the leaf")
	}
}

// A zone whose pool is empty trusts nothing: a peer with a valid leaf for that zone does not pass
// through it, so the empty pool the node gives a zone without a bundle (private-CA mode) fails it
// closed instead of leaving it to the system roots. The other zone still carries the round.
func TestProbeEmptyPoolFailsThatZoneOnly(t *testing.T) {
	p := newPKI(t)
	n := p.zoneLeaf(t, newZone)
	empty := func(string) *x509.CertPool { return x509.NewCertPool() }
	pr := prober(p, n, zonesOf(newZone), func(c *Config) { c.Roots = empty })
	if pr.Probe(context.Background(), loop) {
		t.Fatal("a zone with an empty pool passed")
	}
	both := func(z string) *x509.CertPool {
		if z == newZone {
			return p.caPEM
		}
		return x509.NewCertPool()
	}
	pr = prober(p, n, zonesOf(oldZone, newZone), func(c *Config) { c.Roots = both })
	if !pr.Probe(context.Background(), loop) {
		t.Fatal("the zone with a pool did not carry the round")
	}
}
