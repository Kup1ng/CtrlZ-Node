package rootchain

import (
	"bytes"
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
