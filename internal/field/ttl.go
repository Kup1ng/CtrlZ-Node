package field

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// The TTL and failover part (T-543, 15.8). Two steps:
//
//  1. TTL: ask each resolver of this line for the Endpoint host name over a window and
//     see the TTL it hands out. The node answers HostTTL (30 s, shared-contract 8a.3);
//     a resolver that hands out more raises it, and the failover takes longer.
//  2. Failover, only with --fallback-ip: the tool runs reference clients once a second
//     (clients that re-resolve, and clients that keep one DoT, DoH or DoQ connection to
//     the primary), prints a mark, and at the mark we hold the primary over SSH. The
//     report says, second by second as runs, which node each client reached.
//
// Phones and the OS clients are on the checklist: this tool cannot be them.

// TTLSample is one answer of one resolver at a time since the step began.
type TTLSample struct {
	AtS     float64 `json:"at_s"`
	Outcome string  `json:"outcome"`
	TTL     int     `json:"ttl"` // -1 when the path does not show a TTL
	Class   string  `json:"answer"`
}

// TTLPath is one resolver path.
type TTLPath struct {
	Path     string      `json:"path"`
	Series   []TTLSample `json:"series"`
	MaxTTL   int         `json:"max_ttl"`
	Raised   bool        `json:"raised"` // some answer carried more than HostTTL
	ShowsTTL bool        `json:"shows_ttl"`
}

// Span is a stretch of seconds in which a client got the same outcome.
type Span struct {
	FromS float64 `json:"from_s"`
	ToS   float64 `json:"to_s"`
	Label string  `json:"label"`
}

// FailoverClient is a reference client of the failover run. Times are seconds from the
// hold mark, negative before it.
type FailoverClient struct {
	Client         string   `json:"client"`
	Runs           []Span   `json:"runs"`
	FirstFailS     *float64 `json:"first_fail_s,omitempty"`
	FirstFallbackS *float64 `json:"first_fallback_s,omitempty"`
}

// FailoverReport is the second step.
type FailoverReport struct {
	HoldAt    string           `json:"hold_mark_at"`
	LeadS     float64          `json:"lead_s"`
	DurationS float64          `json:"duration_s"`
	Clients   []FailoverClient `json:"clients"`
}

// TTLReport is the part.
type TTLReport struct {
	HostTTL   int             `json:"host_ttl"`
	Paths     []TTLPath       `json:"paths"`
	NoResolv  bool            `json:"no_resolver_found,omitempty"`
	Failover  *FailoverReport `json:"failover,omitempty"`
	FailoverN string          `json:"failover_skipped,omitempty"`
}

type sample struct {
	at    time.Time
	label string
	ttl   int
}

// classOf says which node of the pair an answer points at. The addresses stay in
// memory: the report gets the word.
func (c *Config) classOf(a []netip.Addr) string {
	p, f := false, false
	for _, v := range a {
		p = p || v == c.DNSIP
		f = f || (c.FallbackIP.IsValid() && v == c.FallbackIP)
	}
	switch {
	case p && f:
		return "both"
	case p:
		return "primary"
	case f:
		return "fallback"
	case len(a) > 0:
		return "other"
	}
	return "none"
}

// hostAsk is one question for the Endpoint host name through one resolver path.
type hostAsk func(ctx context.Context) (outcome, class string, ttl int)

type ttlPathDef struct {
	name string
	ask  hostAsk
	ttl  bool
}

// ttlPaths are the system resolver, each resolver of the line found in resolv.conf,
// and each --resolver. They are named by number; the addresses are not for the report.
func (c *Config) ttlPaths() (paths []ttlPathDef, found bool) {
	q := &Querier{c}
	paths = append(paths, ttlPathDef{name: "system", ask: func(ctx context.Context) (string, string, int) {
		ctx, cancel := context.WithTimeout(ctx, c.Timeout)
		defer cancel()
		a, err := c.Lookup(ctx, c.DoHName)
		if err != nil {
			return classify(err), "none", -1
		}
		return KindOK, c.classOf(a), -1
	}})
	direct := func(name string, ap netip.AddrPort) {
		paths = append(paths, ttlPathDef{name: name, ttl: true, ask: func(ctx context.Context) (string, string, int) {
			r := q.AskResolver(ctx, ap, c.DoHName)
			if !r.OK() {
				return r.Kind, "none", -1
			}
			return KindOK, c.classOf(r.A), r.TTL
		}})
	}
	n := 0
	if !c.NoSysResolvers {
		for _, ap := range systemResolvers() {
			n++
			direct(fmt.Sprintf("system%d", n), ap)
		}
	}
	for i, ap := range c.Resolvers {
		direct(fmt.Sprintf("resolver%d", i+1), ap)
	}
	return paths, n+len(c.Resolvers) > 0
}

// RunTTL runs both steps.
func (c *Config) RunTTL(ctx context.Context, m *marker) *TTLReport {
	rep := &TTLReport{HostTTL: c.HostTTL}
	paths, found := c.ttlPaths()
	rep.NoResolv = !found

	out := make([]TTLPath, len(paths))
	var wg sync.WaitGroup
	for i, p := range paths {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tp := TTLPath{Path: p.name, ShowsTTL: p.ttl, MaxTTL: -1}
			start := time.Now()
			for at := time.Duration(0); at <= c.TTLWindow && ctx.Err() == nil; at += c.TTLStep {
				sleep(ctx, time.Until(start.Add(at)))
				o, cl, ttl := p.ask(ctx)
				tp.Series = append(tp.Series, TTLSample{AtS: ms(time.Since(start)) / 1000, Outcome: o, TTL: ttl, Class: cl})
				if ttl > tp.MaxTTL {
					tp.MaxTTL = ttl
				}
				if ttl > c.HostTTL {
					tp.Raised = true
				}
			}
			out[i] = tp
		}()
	}
	wg.Wait()
	rep.Paths = out

	if !c.FallbackIP.IsValid() {
		rep.FailoverN = "no --fallback-ip"
		return rep
	}
	if ctx.Err() == nil {
		rep.Failover = c.runFailover(ctx, m, paths)
	}
	return rep
}

// runFailover starts the reference clients, marks the hold after the lead-in, runs on
// for the duration, then marks the release.
func (c *Config) runFailover(ctx context.Context, m *marker, paths []ttlPathDef) *FailoverReport {
	q := &Querier{c}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()

	type client struct {
		name string
		f    func(context.Context) (string, int)
		s    []sample
	}
	var cs []*client
	var held []*heldClient
	for _, p := range paths {
		cs = append(cs, &client{name: "resolve-" + p.name, f: func(ctx context.Context) (string, int) {
			o, cl, ttl := p.ask(ctx)
			if o != KindOK {
				return "fail:" + o, -1
			}
			return cl, ttl
		}})
	}
	for _, pr := range []struct {
		key string
		p   Proto
	}{{"doh", DoH}, {"dot", DoT}, {"doq", DoQ}} {
		cs = append(cs, &client{name: "reconnect-" + pr.key, f: func(ctx context.Context) (string, int) {
			return c.reconnectTick(ctx, q, pr.p), -1
		}})
	}
	for _, pr := range []struct {
		key string
		p   Proto
	}{{"doh", DoH}, {"dot", DoT}, {"doq", DoQ}} {
		h := &heldClient{c: c, q: q, p: pr.p}
		held = append(held, h)
		cs = append(cs, &client{name: "held-" + pr.key, f: func(ctx context.Context) (string, int) {
			return h.tick(ctx), -1
		}})
	}

	var wg sync.WaitGroup
	for _, cl := range cs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cl.s = tickLoop(runCtx, cl.f)
		}()
	}
	sleep(ctx, c.FailoverLead)
	holdAt := time.Now()
	m.at(PartTTL, "hold_primary", "hold the primary now")
	sleep(ctx, c.FailoverDuration)
	stop()
	wg.Wait()
	for _, h := range held {
		if h.sess != nil && !h.failed {
			h.sess.Close()
		}
	}
	m.Step(ctx, PartTTL, "release_primary", "bring the primary back now")

	rep := &FailoverReport{HoldAt: holdAt.UTC().Format(time.RFC3339Nano), LeadS: c.FailoverLead.Seconds(), DurationS: c.FailoverDuration.Seconds()}
	for _, cl := range cs {
		rep.Clients = append(rep.Clients, summarizeClient(cl.name, cl.s, holdAt))
	}
	return rep
}

// tickLoop runs f once a second until ctx ends. A slow call moves the next tick, it
// does not pile calls up.
func tickLoop(ctx context.Context, f func(context.Context) (string, int)) []sample {
	var out []sample
	next := time.Now()
	for ctx.Err() == nil {
		at := time.Now()
		l, ttl := f(ctx)
		if ctx.Err() != nil && strings.Contains(l, "fail") {
			break // the call was cut by the end of the run, not by the line
		}
		out = append(out, sample{at: at, label: l, ttl: ttl})
		next = next.Add(time.Second)
		if w := time.Until(next); w > 0 {
			sleep(ctx, w)
		} else {
			next = time.Now()
		}
	}
	return out
}

// hostOf is the Endpoint host name a protocol connects to. --dot-name and --doq-name
// may differ from the DoH name, and a client of that protocol resolves its own host.
func (c *Config) hostOf(p Proto) string {
	switch p {
	case DoT:
		return c.DoTName
	case DoQ:
		return c.DoQName
	}
	return c.DoHName
}

// reconnectTick is a client that resolves the host name with the system resolver and
// asks the address it got: what a client does after its connection dies.
func (c *Config) reconnectTick(ctx context.Context, q *Querier, p Proto) string {
	lctx, cancel := context.WithTimeout(ctx, c.Timeout)
	a, err := c.Lookup(lctx, c.hostOf(p))
	cancel()
	if err != nil {
		return "fail:lookup_" + classify(err)
	}
	if len(a) == 0 {
		return "fail:lookup_empty"
	}
	// The line's resolver may poison or inject the host name. The tool then reports
	// the class and never dials it: an address that was not given must not get a
	// ClientHello with the Endpoint name in its SNI.
	cl := c.classOf(a[:1])
	if cl == "other" {
		return "fail:other_address"
	}
	r := q.Ask(ctx, p, a[0], c.DNSName)
	if !r.OK() {
		return "fail:" + r.Kind
	}
	return cl
}

// heldClient keeps one session to the primary and asks on it every tick until it
// fails, which is when a real client notices the node is gone; then it reconnects as
// reconnectTick does.
type heldClient struct {
	c      *Config
	q      *Querier
	p      Proto
	sess   Session
	opened bool
	failed bool
}

func (h *heldClient) tick(ctx context.Context) string {
	if h.failed {
		return h.c.reconnectTick(ctx, h.q, h.p)
	}
	if !h.opened {
		octx, cancel := context.WithTimeout(ctx, h.c.Timeout)
		s, err := h.q.Open(octx, h.p, h.c.DNSIP)
		cancel()
		if err != nil {
			h.failed = true
			return "held_fail:" + classify(err)
		}
		h.sess, h.opened = s, true
	}
	qctx, cancel := context.WithTimeout(ctx, failoverAskTO)
	defer cancel()
	if _, err := h.sess.Ask(qctx, h.c.DNSName); err != nil {
		h.sess.Close()
		h.failed = true
		return "held_fail:" + classify(err)
	}
	return "held_ok"
}

func summarizeClient(name string, s []sample, hold time.Time) FailoverClient {
	fc := FailoverClient{Client: name}
	off := func(t time.Time) float64 { return ms(t.Sub(hold)) / 1000 }
	var cur *Span
	for i, x := range s {
		at := off(x.at)
		if cur == nil || cur.Label != x.label {
			fc.Runs = append(fc.Runs, Span{FromS: at, ToS: at, Label: x.label})
			cur = &fc.Runs[len(fc.Runs)-1]
		}
		cur.ToS = at
		if i+1 < len(s) {
			cur.ToS = off(s[i+1].at)
		}
		if at < 0 {
			continue
		}
		if fc.FirstFailS == nil && strings.Contains(x.label, "fail") {
			v := at
			fc.FirstFailS = &v
		}
		if fc.FirstFallbackS == nil && x.label == "fallback" {
			v := at
			fc.FirstFallbackS = &v
		}
	}
	return fc
}
