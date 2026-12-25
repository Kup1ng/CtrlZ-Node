package dnsrole

import (
	"crypto/tls"
	"crypto/x509"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
)

// T345F D2: two zones where one lies under the other can only come from a row written before the
// 9.2 rule that refuses a nested dns_zone, but the node must still hand each name the leaf of the
// zone it belongs to, whatever order the keys were loaded or renewed in and whatever order the
// config lists the zones in. The outer wildcard does not cover a name two labels deeper, so the
// wrong leaf is a failed handshake for every client of the inner zone.

const (
	outerZone = "dns.example.net"
	innerZone = "dns.x.dns.example.net"
)

// nestedEnv holds both keys. keyInnerFirst is the load order; renew reloads a zone's key afterwards,
// which moves it to the end of the list the way a renewal does (setZoneKey appends).
func nestedEnv(t *testing.T, cfgInnerFirst, keyInnerFirst bool, renew ...string) *Env {
	e, _ := nestedEnvPools(t, cfgInnerFirst, keyInnerFirst, renew...)
	return e
}

// nestedEnvPools is nestedEnv that also returns, per zone, the CA pool of the key loaded last for it:
// what a client set up for that zone has installed.
func nestedEnvPools(t *testing.T, cfgInnerFirst, keyInnerFirst bool, renew ...string) (*Env, map[string]*x509.CertPool) {
	t.Helper()
	root := t.TempDir()
	name := buildImage(t, root, 5, 2)
	e := newEnv()
	c := nodeConfig(t, "10.0.0.5")
	c.Zones = []string{outerZone, innerZone}
	if cfgInnerFirst {
		c.Zones = []string{innerZone, outerZone}
	}
	e.setConfig(mustMarshal(c))
	im, err := image.Open(filepath.Join(root, store.DirImage, name))
	if err != nil {
		t.Fatal(err)
	}
	e.image.Store(im)
	pools := map[string]*x509.CertPool{}
	load := func(z string) {
		k, pool := zoneKeyCA(t, z, "*."+z, "*.verify."+z)
		pools[z] = pool
		e.apply(&sock.Msg{Type: sock.TypeZoneKey, ZoneKey: k}, "", nil, nil)
	}
	order := []string{outerZone, innerZone}
	if keyInnerFirst {
		order = []string{innerZone, outerZone}
	}
	for _, z := range order {
		load(z)
	}
	for _, z := range renew {
		load(z)
	}
	if n := len(*e.keys.Load()); n != 2 {
		t.Fatalf("keys = %d", n)
	}
	return e, pools
}

// The product provider on the real listeners with nested zones, and a renewal of the outer key in the
// middle of the run. GetCertificate, zoneFor and shared HostZone are three separate code paths that
// must agree on the zone of a name; this proves the one the handshake uses, over DoT, DoQ, DoH and
// DoH3, and that a key appended last by a renewal never takes an inner name away from the inner leaf.
func TestRealListenersGiveNestedZonesTheirOwnLeafThroughARenewal(t *testing.T) {
	// The outer key is loaded last, so a first-held-key-wins lookup would already pick the wrong one.
	e, pools := nestedEnvPools(t, false, true)
	handshake, refused := realListeners(t, e)
	check := func(stage string) {
		t.Helper()
		for _, tr := range []listen.Transport{listen.DoT, listen.DoQ, listen.DoH, listen.DoH3} {
			for _, z := range []string{innerZone, outerZone} {
				name := rid(0) + "." + z
				leaf, err := handshake(tr, name, pools[z])
				if err != nil {
					t.Errorf("%s %s %s: a client with the zone's own CA: %v", stage, tr, name, err)
					continue
				}
				if got := append([]string(nil), leaf.DNSNames...); !sameSet(got, zoneSANs(z)) {
					t.Errorf("%s %s %s: presented a leaf with SANs %v", stage, tr, name, got)
				}
			}
			if _, err := handshake(tr, rid(9)+"."+innerZone, pools[innerZone]); !refused(err) {
				t.Errorf("%s %s: unknown rid under the inner zone: %v", stage, tr, err)
			}
		}
	}
	check("before the renewal")
	// The outer key is renewed during the window; setZoneKey appends it at the end of the list again.
	k, pool := zoneKeyCA(t, outerZone, "*."+outerZone, "*.verify."+outerZone)
	pools[outerZone] = pool
	e.apply(&sock.Msg{Type: sock.TypeZoneKey, ZoneKey: k}, "", nil, nil)
	if n := len(*e.keys.Load()); n != 2 {
		t.Fatalf("keys after the renewal = %d", n)
	}
	check("after the renewal of the outer key")
}

func TestGetCertificateTakesTheLongestZonesKey(t *testing.T) {
	wantInner, wantOuter := zoneSANs(innerZone), zoneSANs(outerZone)
	for _, cfgInnerFirst := range []bool{false, true} {
		for _, keyInnerFirst := range []bool{false, true} {
			for _, renew := range [][]string{nil, {outerZone}, {innerZone}} {
				name := "cfgInnerFirst=" + strconv.FormatBool(cfgInnerFirst) + "/keyInnerFirst=" + strconv.FormatBool(keyInnerFirst) + "/renew=" + joinOrNone(renew)
				t.Run(name, func(t *testing.T) {
					e := nestedEnv(t, cfgInnerFirst, keyInnerFirst, renew...)
					leaf := func(sni string) *tls.Certificate {
						t.Helper()
						c, err := e.GetCertificate(&tls.ClientHelloInfo{ServerName: sni})
						if err != nil || c == nil || c.Leaf == nil {
							t.Fatalf("%q: no certificate (%v)", sni, err)
						}
						return c
					}
					for _, sni := range []string{
						innerZone,                         // the inner apex
						"ns1." + innerZone,                // a reserved name
						rid(0) + "." + innerZone,          // a resolver name of a known rid
						rid(1) + "-laptop." + innerZone,   // the same with a client suffix
						"x.verify." + innerZone,           // a verify name
						rid(0) + ".verify." + innerZone,   // a verify name with a rid
						"NS1." + innerZone,                // case never decides
						rid(0) + "." + innerZone + ".",    // a trailing dot
						rid(0) + "." + innerZone + ":853", // a port, as ParseHost strips it
					} {
						c := leaf(sni)
						if got := sansOf(c); !reflect.DeepEqual(got, wantInner) {
							t.Errorf("%q: SANs %v, want the inner zone's %v", sni, got, wantInner)
						}
					}
					// A name of the outer zone, as before: a rid, the apex, and a name that is no
					// resolver name (two labels under the outer zone but not under the inner one).
					for _, sni := range []string{outerZone, "ns1." + outerZone, rid(0) + "." + outerZone, rid(1) + "-laptop." + outerZone, "x.verify." + outerZone, rid(0) + ".y." + outerZone} {
						c := leaf(sni)
						if got := sansOf(c); !reflect.DeepEqual(got, wantOuter) {
							t.Errorf("%q: SANs %v, want the outer zone's %v", sni, got, wantOuter)
						}
					}
					// The leaf covers the name it was handed for, except the one that is not a name of the zone.
					if err := leaf(rid(0) + "." + innerZone).Leaf.VerifyHostname(rid(0) + "." + innerZone); err != nil {
						t.Errorf("the inner leaf does not cover an inner resolver name: %v", err)
					}
					// An unknown rid under the inner zone is refused: before the shared fix the parse
					// stopped at the outer zone, called the name malformed and let the handshake complete.
					for _, sni := range []string{rid(9) + "." + innerZone, rid(9) + "-c1." + innerZone} {
						if c, err := e.GetCertificate(&tls.ClientHelloInfo{ServerName: sni}); c != nil || err != nil {
							t.Errorf("unknown rid %q: %v %v", sni, c, err)
						}
					}
					if c, err := e.GetCertificate(&tls.ClientHelloInfo{ServerName: rid(9) + "." + outerZone}); c != nil || err != nil {
						t.Errorf("unknown rid under the outer zone: %v %v", c, err)
					}
				})
			}
		}
	}
}

func joinOrNone(zs []string) string {
	if len(zs) == 0 {
		return "none"
	}
	return zs[0]
}
