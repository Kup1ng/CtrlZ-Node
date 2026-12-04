// Package rootchain applies a chain of signed root envelopes to a root a node
// already trusts (p6-ops 4.2 steps 3 and 4).
//
// A root rotation is an Envelope of ctrlz/root signed by the old root and
// co-signed by the new one (manifest.VerifyRoot). The hub sends the newest 16
// of them in NodeConfig.root_chain; the agent applies them to its own root, and
// the root-owned `ctrlz-verify root` applies the same chain to the root-owned
// /etc/ctrlz/root.json before an upgrade verifies a manifest. One function is
// both of them, so the agent and the one-shot cannot disagree on what a chain
// may do, and the shared root-chain vectors run through the one body.
package rootchain

import (
	"fmt"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// MaxItems is the length of NodeConfig.root_chain (p6-ops 7.4, 12). A chain
// longer than this is cut by the hub to its newest 16, so nothing here needs
// more.
const MaxItems = 16

// MaxItemBytes bounds one marshalled envelope (p6-ops 7.4: 16 KiB per item).
const MaxItemBytes = 16 << 10

// Deny says whether a root may be trusted by this binary, in production the lab
// deny list (labroot.Check). It is a parameter so that the vectors, whose
// "lab" key is an ordinary vector key, can name their own list.
type Deny func(*signv1.Root) error

// Step is one envelope that was applied.
type Step struct {
	Version  uint64
	Envelope *signv1.Envelope
}

// Apply moves cur forward through items, in order. An item whose root version is
// not above the one held is history and is skipped without a check: a chain of
// the newest 16 always overlaps what a current node holds, and a skipped item
// changes nothing. Every other item must pass manifest.VerifyRoot against the
// root held at that point (old root's threshold, new root's co-signature,
// version exactly old+1) and then deny.
//
// The first refused item ends the walk. What was applied before it stays: the
// returned root and steps are those reached, together with the error, so the
// caller can keep the progress (a root is trusted step by step, each step is
// complete in itself). Apply changes nothing it was given.
//
// deny is applied to cur first: a chain that starts from a lab root would let
// anyone who holds the published lab keys rotate the node to a root of their
// own, so a root the binary may not trust is not a starting point.
func Apply(cur *signv1.Root, items []*signv1.Envelope, deny Deny) (*signv1.Root, []Step, error) {
	if cur == nil {
		return nil, nil, manifest.ErrBadRoot
	}
	if deny == nil {
		// A nil list would switch the check off without a word, the way a nil
		// "highest" would for ReadArchive (SH14-r1-5).
		return cur, nil, fmt.Errorf("rootchain: no deny list given")
	}
	if err := deny(cur); err != nil {
		return cur, nil, err
	}
	var steps []Step
	for _, it := range items {
		if it == nil {
			return cur, steps, manifest.ErrBadRoot
		}
		// The peek is read before any signature, but it only ever decides to skip
		// an item that cannot change the node. A forged low version gains nothing.
		peek := &signv1.Root{}
		if proto.Unmarshal(it.Payload, peek) == nil && peek.Version != 0 && peek.Version <= cur.Version {
			continue
		}
		next, err := manifest.VerifyRoot(it, cur)
		if err != nil {
			return cur, steps, err
		}
		if err := deny(next); err != nil {
			return cur, steps, err
		}
		steps = append(steps, Step{Version: next.Version, Envelope: it})
		cur = next
	}
	return cur, steps, nil
}

// DecodeWire reads the marshalled envelopes of NodeConfig.root_chain. An item
// that is empty, over MaxItemBytes or no Envelope is an error naming only its
// index; the list is capped at MaxItems.
//
// The bounds are the ones of wire.ValidateNodeConfig and the messages carry the
// words of the shared root-chain vectors ("17 root_chain items", "root_chain item"),
// which the tests check. DecodeWire is stricter in one way: the hub only bounds the
// bytes of an item, while a node has to read each as an Envelope, so a 1-byte item
// the hub lets through is refused here.
func DecodeWire(raw [][]byte) ([]*signv1.Envelope, error) {
	if len(raw) > MaxItems {
		return nil, fmt.Errorf("rootchain: %d root_chain items, at most %d", len(raw), MaxItems)
	}
	out := make([]*signv1.Envelope, 0, len(raw))
	for i, b := range raw {
		if len(b) == 0 || len(b) > MaxItemBytes {
			return nil, fmt.Errorf("rootchain: root_chain item %d is empty or over %d bytes", i, MaxItemBytes)
		}
		e := &signv1.Envelope{}
		if err := proto.Unmarshal(b, e); err != nil {
			return nil, fmt.Errorf("rootchain: root_chain item %d is no envelope", i)
		}
		out = append(out, e)
	}
	return out, nil
}
