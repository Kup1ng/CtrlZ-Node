package rootchain

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

func okDeny(*signv1.Root) error { return nil }

// A nil deny list is an error and not "no list": it would switch the lab-key check off
// without a word, for the agent and for the root-owned one-shot alike.
func TestNilDenyIsRefused(t *testing.T) {
	cur := &signv1.Root{Version: 1}
	got, steps, err := Apply(cur, nil, nil)
	if err == nil || got != cur || len(steps) != 0 {
		t.Fatalf("got %v %v %v", got, steps, err)
	}
}

func TestNilRootIsRefused(t *testing.T) {
	if _, _, err := Apply(nil, nil, okDeny); err == nil {
		t.Fatal("a nil root was accepted as a start")
	}
}

func TestNilItemIsRefused(t *testing.T) {
	cur := &signv1.Root{Version: 1}
	if _, _, err := Apply(cur, []*signv1.Envelope{nil}, okDeny); err == nil {
		t.Fatal("a nil envelope was skipped")
	}
}

// A chain from a root that the deny list refuses never applies, whatever follows it.
func TestDeniedStartingRootAppliesNothing(t *testing.T) {
	cur := &signv1.Root{Version: 1}
	denied := func(*signv1.Root) error { return bytes.ErrTooLarge }
	_, steps, err := Apply(cur, []*signv1.Envelope{{PayloadType: "x"}}, denied)
	if err == nil || len(steps) != 0 {
		t.Fatalf("steps %v err %v", steps, err)
	}
}

func TestDecodeWireBounds(t *testing.T) {
	env, _ := proto.Marshal(&signv1.Envelope{PayloadType: "ctrlz/root"})
	if got, err := DecodeWire([][]byte{env}); err != nil || len(got) != 1 || got[0].PayloadType != "ctrlz/root" {
		t.Fatalf("%v %v", got, err)
	}
	many := make([][]byte, MaxItems+1)
	for i := range many {
		many[i] = env
	}
	if _, err := DecodeWire(many); err == nil {
		t.Error("17 items were accepted")
	}
	if _, err := DecodeWire(many[:MaxItems]); err != nil {
		t.Errorf("16 items: %v", err)
	}
	if _, err := DecodeWire([][]byte{{}}); err == nil {
		t.Error("an empty item was accepted")
	}
	if _, err := DecodeWire([][]byte{bytes.Repeat([]byte{1}, MaxItemBytes+1)}); err == nil {
		t.Error("an item over 16 KiB was accepted")
	}
	if _, err := DecodeWire([][]byte{{0xff, 0xff, 0xff}}); err == nil {
		t.Error("an item that is no envelope was accepted")
	}
}

// The validate cases of the shared root-chain vectors, through DecodeWire: the hub bounds the
// bytes of an item and a node reads each as an Envelope, so the items are real envelopes
// padded to the vector's size. A case that is over the bound must say so in the vector's
// words, which is what keeps the two sides' messages from drifting apart.
func TestVectorsValidateThroughDecodeWire(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "shared", "vectors", "root-chain.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			ID     string `json:"id"`
			Op     string `json:"op"`
			Count  int    `json:"count"`
			Size   int    `json:"size"`
			Expect struct {
				OK            bool   `json:"ok"`
				ErrorContains string `json:"error_contains"`
			} `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range f.Cases {
		if c.Op != "validate" {
			continue
		}
		n++
		t.Run(c.ID, func(t *testing.T) {
			item := paddedEnvelope(t, c.Size)
			raw := make([][]byte, c.Count)
			for i := range raw {
				raw[i] = item
			}
			_, err := DecodeWire(raw)
			if c.Expect.OK != (err == nil) {
				t.Fatalf("error %v, want ok=%v", err, c.Expect.OK)
			}
			if err != nil && !strings.Contains(err.Error(), c.Expect.ErrorContains) {
				t.Errorf("error %q does not contain %q", err, c.Expect.ErrorContains)
			}
		})
	}
	if n != 3 {
		t.Fatalf("the group holds %d validate cases, this test was written for 3: read the new ones", n)
	}
}

// paddedEnvelope is a marshalled Envelope of exactly size bytes. A size too small to hold a
// field (the vector's 1) gets the smallest Envelope there is, which only matters to a case
// that fails on the count before it reads an item.
func paddedEnvelope(t *testing.T, size int) []byte {
	t.Helper()
	pad := size - 14
	for pad >= 0 {
		b, err := proto.Marshal(&signv1.Envelope{PayloadType: "ctrlz/root", Payload: make([]byte, pad)})
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case len(b) == size:
			return b
		case len(b) > size:
			pad -= len(b) - size
		default:
			pad += size - len(b)
		}
	}
	b, _ := proto.Marshal(&signv1.Envelope{PayloadType: "x"})
	return b
}
