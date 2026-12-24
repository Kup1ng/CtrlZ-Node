//go:build unboundlab

package unbound

// The health probe of the Unbound upgrade against a real Unbound (p6-ops 7.3, 11.4). The fake
// replies of probe_test.go say what the probe refuses; only the binary can say what a resolver
// sends, working or broken. Three facts the upgrade rests on:
//
//   - both of the node's rendered configurations answer `localhost. A` from the built-in zone with
//     no root server and no upstream, so a healthy node in a national cut passes;
//   - an Unbound whose validation is broken answers it just the same, so localhost alone proves
//     nothing;
//   - with the local root zone, `. SOA` finds that broken validation with no line at all, in the
//     isolated shape and in the fresh one, whose ZONEMD proof a new process makes for itself.

import (
	"context"
	"crypto"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Shared/rootzone"
)

// deadRoot is in the documentation range, which is on every node's do-not-query-address list: the
// resolvers under test have a root they may never ask, so nothing leaves the machine and nothing
// outside can be resolved.
const deadRoot = "192.0.2.53"

// The ZONEMD record of a lab zone: none, the digest of the zone, or one that does not match it.
const (
	noDigest = iota
	rightDigest
	wrongDigest
)

// signedRootZone is the local root zone of a node, signed as the real one is, and the trust anchor
// that proves it. It delegates nothing, so under it every name of com, net and org provably does
// not exist (the two NSEC records), and it has no `localhost`.
func signedRootZone(t *testing.T, digest int) (zone, anchor string) {
	t.Helper()
	key := func(flags uint16) (*dns.DNSKEY, crypto.Signer) {
		k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 172800},
			Flags: flags, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
		priv, err := k.Generate(256)
		if err != nil {
			t.Fatal(err)
		}
		return k, priv.(crypto.Signer)
	}
	ksk, kskPriv := key(257)
	zsk, zskPriv := key(256)
	var out strings.Builder
	add := func(k *dns.DNSKEY, priv crypto.Signer, set ...dns.RR) {
		t.Helper()
		sig := &dns.RRSIG{Algorithm: k.Algorithm, KeyTag: k.KeyTag(), SignerName: ".",
			Inception: uint32(time.Now().Add(-time.Hour).Unix()), Expiration: uint32(time.Now().Add(30 * 24 * time.Hour).Unix())}
		sig.Hdr.Ttl = set[0].Header().Ttl
		if err := sig.Sign(priv, set); err != nil {
			t.Fatal(err)
		}
		for _, rr := range append(set, sig) {
			out.WriteString(rr.String() + "\n")
		}
	}
	types := "NS SOA RRSIG NSEC DNSKEY"
	if digest != noDigest {
		types += " ZONEMD"
	}
	// The SOA comes first: it is what opens a zone file.
	for _, rr := range []string{
		". 86400 IN SOA a.root-servers.net. nstld.verisign-grs.com. 1 1800 900 604800 86400",
		". 518400 IN NS a.root-servers.net.",
		". 86400 IN NSEC a.root-servers.net. " + types,
		"a.root-servers.net. 518400 IN A " + deadRoot,
		"a.root-servers.net. 86400 IN NSEC . A RRSIG NSEC",
	} {
		add(zsk, zskPriv, mustRR(rr))
	}
	add(ksk, kskPriv, ksk, zsk)
	if digest != noDigest {
		// Serial of the SOA, the simple scheme, SHA-384 (RFC 8976).
		zm := mustRR(". 86400 IN ZONEMD 1 1 1 " + strings.Repeat("00", 48)).(*dns.ZONEMD)
		if digest == rightDigest {
			// The digest leaves the ZONEMD record and its signature out, so it is that of the
			// zone as it stands now.
			_, sum, err := rootzone.Digest([]byte(out.String()), ".")
			if err != nil {
				t.Fatal(err)
			}
			zm.Digest = sum
		}
		add(zsk, zskPriv, zm)
	}
	return out.String(), ksk.String() + "\n"
}

func TestHealthProbeLab(t *testing.T) {
	dir := t.TempDir()
	writeLabTrust(t, dir, deadRoot)
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// labZone writes one zone and its anchor and gives both paths.
	labZone := func(name string, digest int) (string, string) {
		zone, anchor := signedRootZone(t, digest)
		return write(name+".zone", zone), write(name+"-anchor.key", anchor)
	}
	plain, rightAnchor := labZone("plain", noDigest)
	// A key of the same kind that signed nothing: what a wrong or stale root.key is.
	_, wrongAnchor := labZone("other", noDigest)
	digested, digestedAnchor := labZone("digested", rightDigest)
	misdigested, misdigestedAnchor := labZone("misdigested", wrongDigest)
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	bin := labBinary(t, dir)

	// replaceOnce changes one thing of a rendered file and fails when the template no longer has
	// it, so an edit cannot turn into a test of the unchanged file.
	replaceOnce := func(t *testing.T, conf, old, with string) string {
		t.Helper()
		if strings.Count(conf, old) != 1 {
			t.Fatalf("the rendered configuration does not have %q once", old)
		}
		return strings.Replace(conf, old, with, 1)
	}

	for _, shape := range []struct {
		name, short, anchor string
		zone                string
		root                RootMode
		// resolves says whether the two questions that go through the validator are answered.
		resolves bool
	}{
		{"no root zone", "p", "", "", RootOff, false},
		{"isolated root zone", "i", rightAnchor, plain, RootIsolated, true},
		{"wrong trust anchor", "w", wrongAnchor, plain, RootIsolated, false},
		// The normal shape of a node: Unbound proves the ZONEMD record itself and refuses a zone
		// without one. A failed `. SOA` rolls an upgrade back with no look at the line, so a new
		// process must serve this zone with no way out at all.
		{"fresh root zone", "f", digestedAnchor, digested, RootFresh, true},
		// The control of the one above: the digest is what lets that zone be served.
		{"fresh root zone with a wrong digest", "d", misdigestedAnchor, misdigested, RootFresh, false},
	} {
		t.Run(shape.name, func(t *testing.T) {
			for _, k := range []Kind{Identified, Free} {
				p := labParams(t, k, dir, shape.short+"-"+k.String(), u.Username)
				p.Root = shape.root
				if shape.anchor != "" {
					p.TrustAnchor = shape.anchor
				}
				startUnbound(t, bin, dir, shape.short+"-"+k.String(), p, func(conf string) string {
					if shape.root == RootOff {
						return conf
					}
					// The node's path is under /etc; the lab's copy of the zone is here.
					return replaceOnce(t, conf, RootZonePath, shape.zone)
				})
				at := p.Listen.String()
				// Mutation: the template switches the built-in zone off, or a later line of it
				// takes localhost away from it, on either of the two processes.
				if err := ProbeLocalhost(context.Background(), at); err != nil {
					t.Fatalf("%s: localhost was refused: %v", k, err)
				}
				// The process really has no way out, so no pass above or below used one.
				if m := ask(t, p.Listen, "good.example.", dns.TypeA); len(answerAddrs(m)) != 0 || m.Rcode == dns.RcodeSuccess {
					t.Fatalf("%s: an outside name resolved (%s): the lab is not cut off", k, dns.RcodeToString[m.Rcode])
				}
				for _, q := range []struct {
					what string
					ask  func(context.Context, string) error
				}{{". SOA", ProbeRootSOA}, {"a new name", ProbeRandomName}} {
					err := q.ask(context.Background(), at)
					switch {
					case shape.resolves && err != nil:
						t.Errorf("%s: %s was refused with a good zone and anchor: %v", k, q.what, err)
					// A refusal of a reply that arrived; a timeout would prove nothing.
					case !shape.resolves && (err == nil || !strings.HasPrefix(err.Error(), "the answer ")):
						t.Errorf("%s: %s gave %v from an Unbound that cannot resolve it", k, q.what, err)
					}
				}
			}
		})
	}

	// The same Unbound without its built-in zone is a resolver that runs and replies, and cannot
	// resolve: exactly what a reply-is-enough check keeps. So the passes above are the built-in
	// zone's doing and this test can fail.
	t.Run("control without the built-in zone", func(t *testing.T) {
		p := labParams(t, Identified, dir, "ctl", u.Username)
		startUnbound(t, bin, dir, "ctl", p, func(conf string) string {
			return replaceOnce(t, conf, "server:\n", "server:\n    local-zone: \"localhost.\" nodefault\n")
		})
		err := ProbeLocalhost(context.Background(), p.Listen.String())
		// "the answer" is a refusal of a reply that arrived; a timeout would prove nothing.
		if err == nil || !strings.HasPrefix(err.Error(), "the answer ") {
			t.Fatalf("an Unbound that cannot answer localhost gave %v", err)
		}
		t.Logf("refused: %v", err)
	})
}
