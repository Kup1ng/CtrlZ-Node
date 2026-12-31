package proxylab

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Mutations it catches: a dial that waits for a worker past its limit, or one whose wait reads as a
// timeout of the network.
func TestADialNoWorkerTakesIsTheLabsFault(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := handOver(ctx, make(chan func()), func() {})
	var ne net.Error
	if !errors.Is(err, errNoWorker) || errors.As(err, &ne) {
		t.Fatalf("a dial nobody took: %v (a net.Error: %v)", err, ne != nil)
	}
	jobs := make(chan func(), 1)
	if err := handOver(context.Background(), jobs, func() {}); err != nil || len(jobs) != 1 {
		t.Fatalf("a dial with a free worker: %v", err)
	}
}

// Mutations it catches: a fill that fell short of its rate and was judged as one at it, a rate read
// off a fill that never ran.
func TestAFillShortOfItsRateIsNotJudged(t *testing.T) {
	for _, c := range []struct {
		n    int64
		took time.Duration
		ok   bool
	}{
		{480_000, 120 * time.Second, true},
		{480_000, 126 * time.Second, true},
		{480_000, 127 * time.Second, false}, // 94.5% of the rate
		{240_000, 120 * time.Second, false},
		{0, 120 * time.Second, false},
		{480_000, 0, false},
	} {
		got, ok := fillReached(c.n, c.took, 4000)
		if ok != c.ok {
			t.Errorf("%d names in %v: reached %.0f a second, judged %v", c.n, c.took, got, ok)
		}
	}
}

// Mutations it catches: a pacer that lets events through faster than its rate, so that a "paced" fill
// is not one, and one that makes up a long stall with all it missed.
func TestThePacerHoldsItsRate(t *testing.T) {
	p := newPacer(2000)
	// 600 events at 2000 a second, of which the 100 ms of allowance let 200 go at once: at least
	// 200 ms. A lower bound only, which a busy machine cannot break.
	took := func() time.Duration {
		start := time.Now()
		for range 600 {
			p.wait()
		}
		return time.Since(start)
	}
	if got := took(); got < 180*time.Millisecond {
		t.Fatalf("600 events at 2000 a second took %v", got)
	}
	time.Sleep(400 * time.Millisecond)
	if got := took(); got < 180*time.Millisecond {
		t.Fatalf("after a stall 600 events at 2000 a second took %v: the stall was made up", got)
	}
}

// Mutations it catches: opens not bounded, a place not given back, a settle that waits for opens begun
// after it or does not wait for those begun before it.
func TestOpenAttemptsAreBoundedAndSettle(t *testing.T) {
	a := newOpenAttempts(2)
	first, ok1 := a.begin()
	second, ok2 := a.begin()
	if _, ok := a.begin(); ok || !ok1 || !ok2 {
		t.Fatal("two places did not take two attempts and refuse the third")
	}
	settled := make(chan struct{})
	go func() { a.settle(); close(settled) }()
	select {
	case <-settled:
		t.Fatal("settled with two attempts in flight")
	case <-time.After(50 * time.Millisecond):
	}
	first()
	later, ok := a.begin()
	if !ok {
		t.Fatal("the place of an ended attempt was not given back")
	}
	second()
	select {
	case <-settled:
	case <-time.After(5 * time.Second):
		t.Fatal("settle waits for an attempt begun after it")
	}
	later()
}

// Mutations it catches: the dump of a hung case that says each goroutine apart, or has no end.
func TestTheStacksOfAHungCaseAreShort(t *testing.T) {
	quit, up := make(chan struct{}), make(chan struct{})
	defer close(quit)
	for range 2000 {
		go func() { up <- struct{}{}; <-quit }()
	}
	for range 2000 {
		<-up
	}
	var b bytes.Buffer
	// A goroutine that has said it is up may not yet stand where the others do.
	for range 500 {
		b.Reset()
		dumpStacks(&b, 1<<20)
		if strings.Contains(b.String(), "2000 @ ") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(b.String(), "2000 @ ") || b.Len() > 64<<10 {
		t.Fatalf("2000 goroutines of one stack are not said once: %d bytes", b.Len())
	}
	b.Reset()
	dumpStacks(&b, 100)
	if b.Len() > 200 || !strings.Contains(b.String(), "left out") {
		t.Fatalf("a dump over its limit is %d bytes: %q", b.Len(), b.String())
	}
}

// Mutations it catches: the columns of the connection-tracking statistics read as decimal or not
// summed over the processors, and a counter that did not rise said as one that did.
func TestTheKernelCountersAreRead(t *testing.T) {
	m := parseConntrackStat("entries insert_failed drop\n0000000a 00000001 00000000\n0000000a 000000ff 00000000\n")
	if m["insert_failed"] != 256 || m["drop"] != 0 {
		t.Fatalf("%v", m)
	}
	if got := countersRose(map[string]uint64{"a": 1, "b": 2}, map[string]uint64{"a": 4, "b": 2}); got != "a=+3" {
		t.Fatalf("%q", got)
	}
	if got := countersRose(nil, nil); got != "none" {
		t.Fatalf("%q", got)
	}
}

// The figures of the lab's third run are among the rows, so that a change to the rules says what it
// would have done with them.
//
// Mutations it catches: the node's own answers no longer held to the line; the node's share of a miss
// not judged when the control is fit; a slow or lossy control that passes a window.
func TestDNSLineJudgesTheNodeAndNotTheLab(t *testing.T) {
	const limit = 51 * time.Millisecond
	ms := func(f float64) time.Duration { return time.Duration(f * float64(time.Millisecond)) }
	for name, c := range map[string]struct {
		h    dnsHalves
		want []string // a part of each fault
	}{
		"all well":                   {dnsHalves{ms(3), ms(1), ms(5), ms(8), 100, 100}, nil},
		"silent64, run 3":            {dnsHalves{ms(69.2), ms(1.9), ms(76.8), ms(74.1), 673, 673}, []string{"lab's own fault"}},
		"readers, run 3":             {dnsHalves{ms(802), ms(1.6), ms(1075), ms(1065), 2143, 2143}, []string{"lab's own fault"}},
		"onetenant, run 3":           {dnsHalves{ms(50.2), ms(4.1), ms(68.1), ms(80), 1235, 1235}, nil},
		"grants fill, run 3":         {dnsHalves{ms(30.8), ms(23.4), ms(34.3), ms(6.8), 619, 619}, nil},
		"own answers slow":           {dnsHalves{ms(40), ms(60), ms(5), ms(2), 100, 100}, []string{"own answers"}},
		"own answers slow, unfit":    {dnsHalves{ms(40), ms(60), ms(80), ms(80), 100, 100}, []string{"own answers"}},
		"the node delays a miss":     {dnsHalves{ms(58), ms(1), ms(61), ms(5), 100, 100}, []string{"share of a miss"}},
		"share under the added part": {dnsHalves{ms(55), ms(1), ms(59), ms(9.5), 100, 100}, nil},
		"hidden in the whole":        {dnsHalves{ms(50), ms(1), ms(70), ms(2), 100, 100}, []string{"share of a miss"}},
		"control lossy":              {dnsHalves{ms(58), ms(1), ms(61), ms(2), 100, 90}, []string{"lab's own fault"}},
		"no control at all":          {dnsHalves{All: ms(58), Redirect: ms(1), Miss: ms(61)}, []string{"lab's own fault"}},
	} {
		got := c.h.judge(limit)
		if len(got) != len(c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
			continue
		}
		for i := range got {
			if !strings.Contains(got[i], c.want[i]) {
				t.Errorf("%s: %q, want %q", name, got[i], c.want[i])
			}
		}
	}
}

// Mutations it catches: a reply the node's client would not take (id, flags, question), no address
// for an A question, one for another type, a panic on a cut query.
func TestTheLabResolverAnswers(t *testing.T) {
	site := [4]byte{11, 92, 0, 80}
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := new(dns.Msg).SetQuestion("W1-2.L3.Site.lab.", qtype)
		q.CheckingDisabled = true
		q.SetEdns0(1232, true)
		b, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		out, name := answerQuery(b, make([]byte, 0, 512), site)
		if name != "w1-2.l3.site.lab." {
			t.Fatalf("the name asked: %q", name)
		}
		r := new(dns.Msg)
		if err := r.Unpack(out); err != nil {
			t.Fatal(err)
		}
		if !r.Response || r.Id != q.Id || r.Rcode != dns.RcodeSuccess || !r.RecursionDesired || !r.RecursionAvailable ||
			!r.CheckingDisabled || len(r.Question) != 1 || r.Question[0] != q.Question[0] {
			t.Fatalf("the reply to type %d: %v", qtype, r)
		}
		if qtype != dns.TypeA {
			if len(r.Answer) != 0 {
				t.Fatalf("type %d got an answer: %v", qtype, r.Answer)
			}
			continue
		}
		a, ok := r.Answer[0].(*dns.A)
		if len(r.Answer) != 1 || !ok || !a.A.Equal(net.IP(site[:])) || a.Hdr.Ttl != resolverTTL || a.Hdr.Name != q.Question[0].Name {
			t.Fatalf("the answer: %v", r.Answer)
		}
		// Cut anywhere in the question, it is no query.
		for n := range 12 + len("W1-2.L3.Site.lab.") + 5 {
			if out, _ := answerQuery(b[:n], nil, site); out != nil {
				t.Fatalf("%d bytes of a query were answered", n)
			}
		}
		if again, _ := answerQuery(out, nil, site); again != nil {
			t.Fatal("a reply was answered")
		}
	}
}

// lookupBound is what the p99 of the judged lookups must be under: the 1 ms of 12. A runner whose
// processor needs more than half of that for the p99 of the node's answers with nothing else to do
// is held to twice that baseline, and to 5 ms at most (run 8: baseline 1.2 ms, lookups 1.6 ms, and a
// quarter more processor time than run 7 for the same fill). The baseline is taken with an empty
// table, so what the table costs a lookup never moves the bound. Hardware of the target size is
// always held to 1 ms.
func lookupBound(baseline time.Duration, target bool) time.Duration {
	if target {
		return time.Millisecond
	}
	return min(5*time.Millisecond, max(time.Millisecond, 2*baseline))
}

// Mutations it catches: the 1 ms given up on hardware of the target size, or on a runner that can
// show it; a slow runner held to nothing.
func TestLookupsAreHeldToAMillisecondWhereTheHostCanShowIt(t *testing.T) {
	for _, c := range []struct {
		baseline time.Duration
		target   bool
		want     time.Duration
	}{
		{400 * time.Microsecond, false, time.Millisecond},
		{1200 * time.Microsecond, false, 2400 * time.Microsecond},
		{10 * time.Millisecond, false, 5 * time.Millisecond},
		{1200 * time.Microsecond, true, time.Millisecond},
	} {
		if got := lookupBound(c.baseline, c.target); got != c.want {
			t.Errorf("baseline %v, target %v: bound %v, want %v", c.baseline, c.target, got, c.want)
		}
	}
}
