package dnsrole

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
)

// T-345: during a domain change the node holds the keys of two zones, and a client
// that was set up for the old zone must still get the old zone's certificate for its
// own resolver name. These tests pin which leaf each name gets, by the SANs of the
// leaf itself, so a swap of the two keys (or a lookup that ignores the zone) fails.

func sansOf(c *tls.Certificate) []string {
	s := append([]string(nil), c.Leaf.DNSNames...)
	sort.Strings(s)
	return s
}

func zoneSANs(zone string) []string {
	s := []string{zone, "*." + zone, "*.verify." + zone}
	sort.Strings(s)
	return s
}

// twoZoneEnv is an Env in the middle of a domain change: the image knows rid(0) and
// rid(1), the config lists both zones, and the keys were loaded old zone first, as in
// a real change (the node already holds the old key when the new one comes). pools
// holds, per zone, the CA of its leaf: what a client set up for that zone has.
// cfgNewFirst lists the new zone first in the NodeConfig while the keys are still
// loaded old zone first, so the config order and the key load order differ.
func twoZoneEnv(t *testing.T, oldZ, newZ string, cfgNewFirst bool) (*Env, map[string]*x509.CertPool) {
	t.Helper()
	root := t.TempDir()
	name := buildImage(t, root, 5, 2)
	e := newEnv()
	both := nodeConfig(t, "10.0.0.5")
	both.Zones = []string{oldZ, newZ}
	if cfgNewFirst {
		both.Zones = []string{newZ, oldZ}
	}
	e.setConfig(mustMarshal(both))
	im, err := image.Open(filepath.Join(root, store.DirImage, name))
	if err != nil {
		t.Fatal(err)
	}
	e.image.Store(im)
	pools := map[string]*x509.CertPool{}
	for _, z := range []string{oldZ, newZ} {
		k, pool := zoneKeyCA(t, z, "*."+z, "*.verify."+z)
		pools[z] = pool
		e.apply(&sock.Msg{Type: sock.TypeZoneKey, ZoneKey: k}, "", nil, nil)
	}
	if n := len(*e.keys.Load()); n != 2 {
		t.Fatalf("keys = %d", n)
	}
	return e, pools
}

func TestCertificateProviderWithTwoZonesAndTheRetiredOne(t *testing.T) {
	const zoneA, zoneB = "dns.example.net", "dns.new.example"
	// Both load orders: the fallback is the first key held, and zoneA sorts before
	// zoneB, so only the reversed run tells load order from alphabetical order. Each
	// is also run with the config zones in the reverse of the load order, so a rule
	// that took the key of the first config zone (and not the first key held) fails
	// the fallback pin.
	for _, order := range []struct{ oldZ, newZ string }{{zoneA, zoneB}, {zoneB, zoneA}} {
		for _, cfgNewFirst := range []bool{false, true} {
			t.Run("old="+order.oldZ+"/cfgNewFirst="+strconv.FormatBool(cfgNewFirst), func(t *testing.T) {
				twoZones(t, order.oldZ, order.newZ, cfgNewFirst)
			})
		}
	}
}

func twoZones(t *testing.T, oldZ, newZ string, cfgNewFirst bool) {
	e, _ := twoZoneEnv(t, oldZ, newZ, cfgNewFirst)
	hello := func(sni string) *tls.ClientHelloInfo { return &tls.ClientHelloInfo{ServerName: sni} }
	leafFor := func(sni string) *tls.Certificate {
		t.Helper()
		c, err := e.GetCertificate(hello(sni))
		if err != nil || c == nil || c.Leaf == nil {
			t.Fatalf("%q: no certificate (%v)", sni, err)
		}
		return c
	}
	wantOld, wantNew := zoneSANs(oldZ), zoneSANs(newZ)
	for _, tc := range []struct {
		zone string
		want []string
	}{{oldZ, wantOld}, {newZ, wantNew}} {
		up := strings.ToUpper(tc.zone)
		for _, sni := range []string{
			"ns1." + tc.zone,                   // a reserved name
			rid(0) + "." + tc.zone,             // a resolver name of a known rid
			rid(1) + "-laptop." + tc.zone,      // the same with a client suffix
			rid(0) + ".verify." + tc.zone,      // a verify name
			"x.verify." + tc.zone,              // a verify name with no rid
			"dns.VERIFY." + tc.zone,            // an upper-case label: pins the certificate choice only
			"NS1." + up,                        // the zone part in upper case decides the leaf too
			strings.ToUpper(rid(0)) + "." + up, // a known rid, upper case: pins the leaf only (the fold of the parse is proven by the upper-case unknown rid below)
			tc.zone,                            // the apex
		} {
			c := leafFor(sni)
			if got := sansOf(c); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%q: SANs %v, want those of %s: %v", sni, got, tc.zone, tc.want)
			}
			if err := c.Leaf.VerifyHostname(sni); err != nil {
				t.Errorf("%q: the leaf does not cover its own name: %v", sni, err)
			}
		}
	}
	// A rid the image does not know is refused in either zone, as with one zone. The
	// upper-case name goes through the host parse, which folds case itself.
	for _, z := range []string{oldZ, newZ} {
		for _, sni := range []string{rid(9) + "." + z, strings.ToUpper(rid(9) + "." + z)} {
			if c, err := e.GetCertificate(hello(sni)); c != nil || err != nil {
				t.Errorf("unknown rid %q: %v %v", sni, c, err)
			}
		}
	}
	// A name of neither zone gets the fallback, which is the first key held: the old
	// zone's, because it was loaded first. The code defines this; it is pinned so that
	// a change of the rule is a decision and not an accident.
	for _, sni := range []string{"nothing.example.org", "ns1.dns.third.example", ""} {
		if got := sansOf(leafFor(sni)); !reflect.DeepEqual(got, wantOld) {
			t.Errorf("%q: the fallback has SANs %v, want the first key's %v", sni, got, wantOld)
		}
	}

	// The window ends: the NodeConfig drops the old zone and the node drops its key.
	one := nodeConfig(t, "10.0.0.5")
	one.Version = 2
	one.Zones = []string{newZ}
	e.setConfig(mustMarshal(one))
	if n := len(*e.keys.Load()); n != 1 {
		t.Fatalf("keys after the window = %d", n)
	}
	// The new zone is unchanged.
	for _, sni := range []string{"ns1." + newZ, rid(0) + "." + newZ, rid(0) + ".verify." + newZ, newZ} {
		if got := sansOf(leafFor(sni)); !reflect.DeepEqual(got, wantNew) {
			t.Errorf("%q after retirement: SANs %v, want %v", sni, got, wantNew)
		}
	}
	// The old zone's names now get the fallback, which is the new zone's leaf, and
	// never the old one's. A client that still uses the old zone fails the name check,
	// which is the end of the window and not a fault of the node.
	for _, sni := range []string{"ns1." + oldZ, rid(0) + ".verify." + oldZ, oldZ, "x.verify." + oldZ} {
		c := leafFor(sni)
		if got := sansOf(c); !reflect.DeepEqual(got, wantNew) {
			t.Errorf("%q after retirement: SANs %v, want the fallback %v", sni, got, wantNew)
		}
		if c.Leaf.VerifyHostname(sni) == nil {
			t.Errorf("%q: the leaf of the live zone must not cover a name of the retired zone", sni)
		}
	}
	// A resolver name of the retired zone is no resolver name any more: the zone is
	// not in the config, so the name is not parsed as a rid and completes the
	// handshake with the fallback, as any out-of-zone name does.
	if got := sansOf(leafFor(rid(0) + "." + oldZ)); !reflect.DeepEqual(got, wantNew) {
		t.Errorf("rid under the retired zone: SANs %v, want %v", got, wantNew)
	}
}

// T-345 on the real listeners: the product's own Env.GetCertificate is wired into the
// real DoT, DoQ, DoH and DoH3 listeners of a node that holds two zones, and a client
// that has only the CA of one zone handshakes for that zone's resolver name, sees that
// zone's leaf, and cannot verify a name of the other zone. This is the wiring that the
// internal/dns tests, which model the provider, do not prove.
func TestRealListenersPresentEachZonesLeafDuringATransition(t *testing.T) {
	const oldZ, newZ = "dns.example.net", "dns.new.example"
	e, pools := twoZoneEnv(t, oldZ, newZ, false)
	handshake, refused := realListeners(t, e)
	for _, tr := range []listen.Transport{listen.DoT, listen.DoQ, listen.DoH, listen.DoH3} {
		for _, z := range []string{oldZ, newZ} {
			other := newZ
			if z == newZ {
				other = oldZ
			}
			name := rid(0) + "." + z
			leaf, err := handshake(tr, name, pools[z])
			if err != nil {
				t.Errorf("%s %s: a client with the zone's own CA: %v", tr, name, err)
				continue
			}
			if got := append([]string(nil), leaf.DNSNames...); !sameSet(got, zoneSANs(z)) {
				t.Errorf("%s %s: presented a leaf with SANs %v", tr, name, got)
			}
			// In this fixture each zone has its own independent CA, so a client holding
			// only the other zone's CA fails with UnknownAuthority. Production differs:
			// one CA key is re-issued under name constraints (hubpki issueZoneCA), and a
			// client whose CA does not cover the name gets CertificateInvalidError. The
			// node's choice of leaf is proven by the SAN check above, not by this error.
			var ua x509.UnknownAuthorityError
			if _, err := handshake(tr, name, pools[other]); !errors.As(err, &ua) {
				t.Errorf("%s %s: the other zone's CA verified it: %v", tr, name, err)
			}
			// A rid the image does not know gets the unrecognized_name alert in each zone.
			if _, err := handshake(tr, rid(9)+"."+z, pools[z]); !refused(err) {
				t.Errorf("%s unknown rid under %s: %v", tr, z, err)
			}
		}
	}
}

func sameSet(a, b []string) bool {
	sort.Strings(a)
	sort.Strings(b)
	return reflect.DeepEqual(a, b)
}

// realListeners starts the product listeners on loopback with the product certificate provider of
// e, and returns a handshake that dials one transport with the CA pool of a client set up for some
// zone and gives the leaf the node presented, and a test for the unrecognized_name refusal.
func realListeners(t *testing.T, e *Env) (handshake func(tr listen.Transport, sni string, pool *x509.CertPool) (*x509.Certificate, error), refused func(error) bool) {
	t.Helper()
	set, err := limits.NewSet(limits.Default())
	if err != nil {
		t.Fatal(err)
	}
	// freePorts probes and then releases its ports, so another package's test can take
	// one before Start binds it. Retry with fresh ports and fail after that: a skip
	// here would turn the only real-provider-on-real-listeners proof into a silent pass.
	var (
		srv     *listen.Server
		b, c    int
		lastErr error
	)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	for attempt := 0; attempt < 5 && srv == nil; attempt++ {
		var a int
		a, b, c = freePorts(t) // skips only when the range has no three free ports
		cfg := freeBase(a)
		cfg.Ports = listen.Ports{DNS: uint16(a), TLS: uint16(b), HTTPS: uint16(c)}
		cfg.Bind = netip.MustParseAddr("127.0.0.1")
		cfg.Transports = []listen.Transport{listen.DoT, listen.DoQ, listen.DoH, listen.DoH3}
		cfg.Limits = set
		cfg.GetCertificate = e.GetCertificate
		srv, lastErr = listen.Start(ctx, cfg)
	}
	if srv == nil {
		t.Fatalf("the real listeners did not start after 5 attempts: %v", lastErr)
	}
	t.Cleanup(srv.Close)

	// handshake dials one transport with the CA pool of a client set up for some zone
	// and returns the leaf the node presented.
	handshake = func(tr listen.Transport, sni string, pool *x509.CertPool) (*x509.Certificate, error) {
		conf := &tls.Config{RootCAs: pool, ServerName: sni, MinVersion: tls.VersionTLS12}
		switch tr {
		case listen.DoT, listen.DoH:
			port := b
			if tr == listen.DoH {
				port, conf.NextProtos = c, []string{"h2"}
			}
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", "127.0.0.1:"+strconv.Itoa(port), conf)
			if err != nil {
				return nil, err
			}
			defer conn.Close()
			return conn.ConnectionState().PeerCertificates[0], nil
		}
		port, alpn := b, "doq"
		if tr == listen.DoH3 {
			port, alpn = c, "h3"
		}
		conf.NextProtos = []string{alpn}
		dctx, dcancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer dcancel()
		qc, err := quic.DialAddr(dctx, "127.0.0.1:"+strconv.Itoa(port), conf, nil)
		if err != nil {
			return nil, err
		}
		defer qc.CloseWithError(0, "")
		return qc.ConnectionState().TLS.PeerCertificates[0], nil
	}
	refused = func(err error) bool {
		var qerr *quic.TransportError
		return err != nil && (strings.Contains(err.Error(), "unrecognized name") || (errors.As(err, &qerr) && qerr.ErrorCode == 0x100+112))
	}
	return handshake, refused
}
