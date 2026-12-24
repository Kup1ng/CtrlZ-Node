package blockpage

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
)

// A need_key that could not be sent (the agent link is down) does not start the
// 10 s pause: the next handshake, with the agent back, asks at once (B6-r3-1).
func TestUnsentKeyAskDoesNotStartThePause(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	sent := 0
	linkUp := false
	k := newKeyring(func(_, _ []byte, _ bool) bool {
		if !linkUp {
			return false
		}
		sent++
		return true
	}, nil, func() time.Time { return now })
	k.setEpoch([]byte("EPOCH001"))

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := k.get(ctx, ids(1), ids(2), false); err != ErrNoKey {
		t.Fatalf("with the link down: %v", err)
	}
	linkUp = true
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	_, _ = k.get(ctx2, ids(1), ids(2), false)
	if sent != 1 {
		t.Fatalf("%d need_key sent after the link came back, want 1", sent)
	}
	// A sent ask still paces the next one.
	ctx3, cancel3 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel3()
	_, _ = k.get(ctx3, ids(1), ids(2), false)
	if sent != 1 {
		t.Fatalf("a second ask went out inside the pause (%d)", sent)
	}
}

// A refund from a window that has turned does not take a count from the new one
// (B6-r3-2).
func TestRefundOfAnEarlierHourLeavesTheNewWindowAlone(t *testing.T) {
	now := time.Unix(10*3600+3599, 0)
	u, err := newUnblocker(func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	src := []byte{192, 0, 2, 7}
	oldHour, ok := u.admit(ids(1), src)
	if !ok {
		t.Fatal("first request refused")
	}
	now = now.Add(2 * time.Second) // the clock hour turns
	newHour, ok := u.admit(ids(1), src)
	if !ok || newHour == oldHour {
		t.Fatalf("second request: ok=%v hours %d %d", ok, oldHour, newHour)
	}
	u.refund(oldHour, ids(1), src)
	var sk srcKey
	copy(sk.endpoint[:], ids(1))
	copy(sk.source[:], src)
	if u.perSrc[sk] != 1 || u.perEP[sk.endpoint] != 1 {
		t.Fatalf("the new window lost a count: %d %d", u.perSrc[sk], u.perEP[sk.endpoint])
	}
	// A refund inside its own window still gives the count back.
	u.refund(newHour, ids(1), src)
	if u.perSrc[sk] != 0 || u.perEP[sk.endpoint] != 0 {
		t.Fatalf("own-window refund did not apply: %d %d", u.perSrc[sk], u.perEP[sk.endpoint])
	}
}

// G-NG3-15: a blob that is not the one its hash names is no page: the ask ends with the default
// page and the wrong bytes are never cached under that hash.
func TestPageThatDoesNotMatchItsHashIsNotCached(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	var pc *pageCache
	var good []byte
	pc = newPageCache(func(hash []byte) bool {
		go pc.deliver(hash, good) // a blob of other bytes than the hash names
		return true
	}, func() time.Time { return now })
	rec, err := proto.Marshal(formPage(policyv1.UnblockMode_UNBLOCK_MODE_NONE))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePage(rec); err != nil {
		t.Fatal("setup: the record must be a valid page: ", err)
	}
	good = rec
	hash := make([]byte, 32)
	hash[0] = 7
	if p := pc.get(context.Background(), ids(1), hash); p != defaultPage {
		t.Fatal("a blob that does not match its hash was served")
	}
	var h [32]byte
	copy(h[:], hash)
	pc.mu.Lock()
	_, cached := pc.lru.Get(h)
	pc.mu.Unlock()
	if cached {
		t.Fatal("the wrong bytes were cached")
	}
}
