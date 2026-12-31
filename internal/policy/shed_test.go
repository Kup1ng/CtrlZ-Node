package policy

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/netclass"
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

// The account asking second joins the first account's fetch twice in a row, both turned away: it
// still gets an answer of its own and is not told that it was turned away. Mutation caught: after
// the second look the caller's own fetch is not made, so another account's quota decides it.
func TestTwoRefusedFetchesOfAnotherAccountInARow(t *testing.T) {
	full := &oneAccountShed{full: account.ID{1}, release: make(chan struct{}), entered: make(chan struct{}, 4)}
	b := &askedThrice{oneAccountShed: full}
	res := &Resolver{Cache: cache.New(cache.Config{}), Segment: cache.Shared, Backend: b,
		Shed: func(err error) bool { return errors.Is(err, resolve.ErrStreamShare) }}
	n, err := names.FromString("public.example.com")
	if err != nil {
		t.Fatal(err)
	}
	type got struct {
		a      *sharedpolicy.TrueAnswer
		turned bool
	}
	ask := func(id account.ID) chan got {
		c := make(chan got, 1)
		go func() {
			a, turned := res.LookupTurned(account.With(context.Background(), id), n, dns.TypeA, sharedpolicy.ResolveParams{})
			c <- got{a, turned}
		}()
		return c
	}
	// joined waits until the second caller's look has missed the cache, and a little for its join.
	joined := func(misses uint64) {
		for end := time.Now().Add(5 * time.Second); res.Cache.Stats(cache.Shared).Misses < misses; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the second caller never looked")
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	var firstAgain chan got
	// The third read of the route is the second look of the second caller: the first account's
	// next fetch is started there, so that the look finds it.
	b.third = func() {
		firstAgain = ask(account.ID{1})
		<-full.entered
	}
	first := ask(account.ID{1})
	<-full.entered
	second := ask(account.ID{2})
	joined(2)
	full.release <- struct{}{}
	joined(4)
	full.release <- struct{}{}

	a2 := <-second
	if a2.turned || a2.a.Failed || len(a2.a.Answer) != 1 {
		t.Fatalf("the other account: turned %v, failed %v", a2.turned, a2.a.Failed)
	}
	for _, c := range []chan got{first, firstAgain} {
		if a1 := <-c; !a1.turned || !a1.a.Failed {
			t.Fatalf("the account whose share is full: turned %v, failed %v", a1.turned, a1.a.Failed)
		}
	}
	if got := full.others.Load(); got != 1 {
		t.Fatalf("%d fetches under the other account, want 1", got)
	}
}

// askedThrice calls third once, at the third read of the route.
type askedThrice struct {
	*oneAccountShed
	reads atomic.Int64
	third func()
}

func (b *askedThrice) Route(*names.Name, uint16) string {
	if b.reads.Add(1) == 3 {
		b.third()
	}
	return ""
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

// turnsAway is an upstream that has no stream for one account, which it says once released,
// and answers everybody else, the health checks included.
type turnsAway struct {
	full             account.ID
	release, entered chan struct{}
}

func (u *turnsAway) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	if id, ok := account.From(ctx); ok && id == u.full {
		u.entered <- struct{}{}
		<-u.release
		return nil, resolve.ErrStreamShare
	}
	return fixedUpstream{"192.0.2.9"}.Exchange(ctx, req)
}

// failing is the second upstream, whose reply to a lookup fails the name. asked counts the
// lookups, not the health checks.
type failing struct {
	rcode int
	ip    string // an address for the Sanity Gate to refuse
	asked atomic.Int64
}

func (u *failing) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	if _, ok := account.From(ctx); ok {
		u.asked.Add(1)
	}
	if u.ip != "" {
		return fixedUpstream{u.ip}.Exchange(ctx, req)
	}
	m := new(dns.Msg)
	m.SetRcode(req, u.rcode)
	return m, nil
}

// Two accounts ask one name at once and the fetch is the first one's, whose share of the good
// upstream is full, so the second upstream's reply fails the name. The first account gets that
// reply's outcome, not a turned-away lookup, and the reply is judged as any: counted and noted.
// The second account is not told it and gets the good upstream's answer (R2-2, p4b-proxy 5.3).
// Mutations caught: the Router's reply without the word that a member was turned away, and the
// first account told that nothing was asked for it.
func TestAReplyBesideARefusedStreamIsNotToldToAnotherAccount(t *testing.T) {
	for name, tc := range map[string]struct {
		rcode    int
		ip       string
		rejected int64
	}{
		"SERVFAIL":            {rcode: dns.RcodeServerFailure},
		"REFUSED":             {rcode: dns.RcodeRefused},
		"NOTIMP":              {rcode: dns.RcodeNotImplemented},
		"an injected address": {ip: "10.10.34.35", rejected: 1},
	} {
		t.Run(name, func(t *testing.T) {
			good := &turnsAway{full: account.ID{1}, release: make(chan struct{}), entered: make(chan struct{}, 4)}
			bad := &failing{rcode: tc.rcode, ip: tc.ip}
			router, err := resolve.NewRouter(resolve.RouterConfig{Mode: commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM,
				Upstreams: []resolve.Member{{ID: [16]byte{1}, X: good, Every: time.Hour}, {ID: [16]byte{2}, X: bad, Every: time.Hour}}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(router.Close)
			var rejected atomic.Int64
			res := &Resolver{Cache: cache.New(cache.Config{}), Segment: cache.Shared, Backend: router,
				Rejected: func() { rejected.Add(1) },
				Shed:     func(err error) bool { return errors.Is(err, resolve.ErrStreamShare) }}
			n, err := names.FromString("public.example.com")
			if err != nil {
				t.Fatal(err)
			}
			type got struct {
				a      *sharedpolicy.TrueAnswer
				turned bool
			}
			ask := func(id account.ID) chan got {
				c := make(chan got, 1)
				go func() {
					a, turned := res.LookupTurned(account.With(context.Background(), id), n, dns.TypeA, sharedpolicy.ResolveParams{})
					c <- got{a, turned}
				}()
				return c
			}
			first := ask(account.ID{1})
			<-good.entered
			second := ask(account.ID{2})
			waitInFlight(t, 2)
			close(good.release)

			a1, a2 := <-first, <-second
			if a1.turned || !a1.a.Failed || a1.a.RCode != sharedpolicy.RCodeServFail {
				t.Fatalf("the account whose share is full: turned %v, failed %v, rcode %d", a1.turned, a1.a.Failed, a1.a.RCode)
			}
			if a2.turned || a2.a.Failed || len(a2.a.Answer) != 1 {
				t.Fatalf("the other account: turned %v, failed %v, rcode %d", a2.turned, a2.a.Failed, a2.a.RCode)
			}
			// The proof of the join: the second caller looked twice, the first one once.
			if got := res.Cache.Stats(cache.Shared).Misses; got != 3 {
				t.Fatalf("%d cache misses, want 3: the second caller did not join the first one's fetch", got)
			}
			if got := bad.asked.Load(); got != 1 {
				t.Fatalf("the second upstream was asked %d times, want 1", got)
			}
			if got := rejected.Load(); got != tc.rejected {
				t.Fatalf("%d rejected answers counted, want %d", got, tc.rejected)
			}
			if c, ok := res.GateClass(n); ok != (tc.ip != "") || (ok && c != netclass.Injected) {
				t.Fatalf("the Gate's note of the name: %v %v", c, ok)
			}
		})
	}
}

// waitInFlight waits until n callers stand in the cache's wait for a flight. The cache has no
// word of a join, and a sleep would let a slow machine run a test with no join in it.
func waitInFlight(t *testing.T, n int) {
	t.Helper()
	buf := make([]byte, 1<<20)
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		waiting := 0
		for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			// The select of Cache.Do comes after the join: a caller seen there has joined.
			head, frames, _ := strings.Cut(g, "\n")
			if strings.Contains(head, "[select") && strings.Contains(frames, "cache.(*Cache).Do(") {
				waiting++
			}
		}
		if waiting == n {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%d callers wait for a flight, want %d", waiting, n)
		}
	}
}
