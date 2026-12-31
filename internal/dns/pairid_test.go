package dns

import (
	"bytes"
	"testing"

	"github.com/miekg/dns"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// otherPair is a pair that exists and that neither node of the test pair is in. It has no
// fallback, which must not make it read as no pair and so as the global one.
func otherPair() *policyv1.Pair {
	return &policyv1.Pair{PairId: bytes.Repeat([]byte{0xAB}, 16), Primary: storetest.NodeID(2), LocationBitmap: []byte{0x60}}
}

// The Panel writes 16 zero bytes as the pair_id of every Endpoint. It names no pair, so the
// Endpoint is the global pair's (8a.2 step 2): a Redirect to a location answers with the
// pair's PROXY_IPs, and its Grant reaches the peer, which takes it. The explicit id of the
// same pair must do the same.
func TestAZeroPairIDRedirectsToALocationAndReachesThePeer(t *testing.T) {
	for _, c := range []struct {
		label string
		id    []byte
	}{
		{"16 zero bytes, as the Panel writes", make([]byte, 16)},
		{"the pair's own id", storetest.Table(3, 0).GlobalPairId},
	} {
		t.Run(c.label, func(t *testing.T) {
			set := func(in *image.Input) { in.Endpoints[eid(epP1)].PairId = c.id }
			a, b := newPNode(t, 0, set), newPNode(t, 1, set)
			const src, name = "127.0.0.1", "pub.example.com"
			wantA(t, "both proxies of the pair", a.w.dot(epP1, name, dns.TypeA), "8.8.8.8", "8.8.4.4")
			a.pump(b)
			h, ok := b.holder(src, name)
			if !ok || h.Endpoint != eid(epP1) || h.Origin != a.self {
				t.Fatalf("the peer did not take the Grant: %+v %v", h, ok)
			}
			b.g.pass()
			if _, ok := b.holder(src, name); !ok {
				t.Fatal("the peer's next pass ended the copy")
			}
		})
	}
}

// The trust side of the same rule. The peer refuses a forward whose Endpoint its own record
// puts in a pair it is not in, and the sender never names the peer's proxy for an Endpoint
// of another pair.
func TestAnEndpointOfAnotherPairIsStillRefusedByThePeer(t *testing.T) {
	withPair := func(move bool) func(*image.Input) {
		return func(in *image.Input) {
			in.Member.Pairs = append(in.Member.Pairs, otherPair())
			if move {
				in.Endpoints[eid(epP1)].PairId = otherPair().PairId
			}
		}
	}
	const src, name = "127.0.0.1", "pub.example.com"

	a, b := newPNode(t, 0, withPair(false)), newPNode(t, 1, withPair(true))
	a.w.dot(epP1, name, dns.TypeA)
	a.pump(b)
	if a.sentN != 1 {
		t.Fatalf("setup: one forward goes to the peer: %d", a.sentN)
	}
	if h, ok := b.holder(src, name); ok {
		t.Fatalf("the peer took the Grant of an Endpoint of another pair: %+v", h)
	}

	moved := newPNode(t, 0, withPair(true))
	wantA(t, "the peer of another pair is not named", moved.w.dot(epP1, name, dns.TypeA), "8.8.8.8")
}
