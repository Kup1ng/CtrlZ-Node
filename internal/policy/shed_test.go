package policy

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/cache"
	"github.com/Kup1ng/CtrlZ-Node/internal/resolve"
	"github.com/Kup1ng/CtrlZ-Node/internal/resolve/account"
)

// oneAccountShed turns away every lookup of one account, when told to, and answers the
// others.
type oneAccountShed struct {
	full    account.ID
	release chan struct{}
	entered chan struct{}
	others  atomic.Int64
}

func (b *oneAccountShed) Route(*names.Name, uint16) string { return "" }

func (b *oneAccountShed) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error) {
	if id, _ := account.From(ctx); id == b.full {
		b.entered <- struct{}{}
		<-b.release
		return nil, "", resolve.ErrStreamShare
	}
	b.others.Add(1)
	resp, err := fixedUpstream{"192.0.2.9"}.Exchange(ctx, req)
	return resp, "", err
}

// Two accounts ask one name at once and the fetch is the first one's, whose share is
// full. The first gets SERVFAIL; the second is not failed for it and asks under its own
// account. Mutations caught: no second look (the second account gets SERVFAIL), a
// second look by the caller that was turned away (two fetches for it), and the mark of
// the refusal left in the answer's RCODE.
func TestSharedFetchRefusedForAnotherAccountIsAskedAgain(t *testing.T) {
	b := &oneAccountShed{full: account.ID{1}, release: make(chan struct{}), entered: make(chan struct{}, 4)}
	res := &Resolver{Cache: cache.New(cache.Config{}), Segment: cache.Shared, Backend: b,
		Shed: func(err error) bool { return errors.Is(err, resolve.ErrStreamShare) }}
	n, err := names.FromString("public.example.com")
	if err != nil {
		t.Fatal(err)
	}
	ask := func(id account.ID) chan *sharedpolicy.TrueAnswer {
		c := make(chan *sharedpolicy.TrueAnswer, 1)
		go func() {
			a, _ := res.Lookup(account.With(context.Background(), id), n, dns.TypeA, sharedpolicy.ResolveParams{})
			c <- a
		}()
		return c
	}
	first := ask(account.ID{1})
	<-b.entered
	second := ask(account.ID{2})
	// Let the second join the flight: its cache miss is counted before it does.
	for end := time.Now().Add(5 * time.Second); res.Cache.Stats(cache.Shared).Misses < 2; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the second caller never looked")
		}
	}
	time.Sleep(50 * time.Millisecond)
	close(b.release)

	a1, a2 := <-first, <-second
	if !a1.Failed || a1.RCode != sharedpolicy.RCodeServFail {
		t.Fatalf("the account whose share is full: failed %v, rcode %d", a1.Failed, a1.RCode)
	}
	if a2.Failed || len(a2.Answer) != 1 {
		t.Fatalf("the other account: failed %v, rcode %d", a2.Failed, a2.RCode)
	}
	if got := b.others.Load(); got != 1 {
		t.Fatalf("%d fetches under the other account, want 1", got)
	}
	select {
	case <-b.entered:
		t.Fatal("the refused account was asked for a second time")
	default:
	}
}
