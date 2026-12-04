package grant

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/vectors"
)

// The grants vector group (p4b-proxy 15.1, 15.5) through the node's own table.
//
// shared/vectors holds a plain model of the Grant table (grantmodel.go) and a script
// per case: put, lookup, open, close, end, sent, state, stats on one or two nodes.
// RunGrantCase runs the script against that model only. This file runs the same
// script against the real Table, Conns and the judge shape of 4.6, and renders the
// state the way the model does, so the two have to agree on every case. Without it
// the model could be right and the node wrong, or the other way round, and nothing
// would say so (the leave rule of G-NG1-4 was such a case).
//
// What the adapter has to translate, and why each part is not a way round the code
// under test:
//   - names are text in a vector and 16-byte hashes in the table, so a small interner
//     maps one to the other and back for the dump;
//   - a vector gives the client ASNs only on lookup and open steps, while the table
//     indexes the ASN of a source when its first holder is written, so the adapter
//     reads the first non-zero ASN of every address from the whole case up front (an
//     address has one ASN, as in a GeoIP database);
//   - the model's caps are single numbers (GrantLimits) where the node has more pools,
//     so the pools the model has no number for get room that cannot refuse;
//   - the model remembers per connection which holders have ended, the node judges
//     from the image, which is state that stays. The judge here therefore keeps the
//     holders a cause has ended, until the same holder is written again.

// baseTime is the instant of t=0 in a case. Any value works; it only has to be fixed.
const baseTime = 1_800_000_000

type vecIDs struct {
	byName map[string][16]byte
	byID   map[[16]byte]string
}

func newVecIDs() *vecIDs {
	return &vecIDs{byName: map[string][16]byte{}, byID: map[[16]byte]string{}}
}

// id maps a name to its 16 bytes. The empty name is the zero value, which is what
// "no client" and "decided here" are in a Holder.
func (v *vecIDs) id(name string) [16]byte {
	if name == "" {
		return [16]byte{}
	}
	if id, ok := v.byName[name]; ok {
		return id
	}
	sum := sha256.Sum256([]byte(name))
	var id [16]byte
	copy(id[:], sum[:16])
	v.byName[name], v.byID[id] = id, name
	return id
}

func (v *vecIDs) name(id [16]byte) string {
	if id == ([16]byte{}) {
		return ""
	}
	return v.byID[id]
}

// anonClaim is the claim of a put that says claim:true and names none.
const anonClaim = "\x00anonymous-claim"

type vecWorld struct {
	lim   vectors.GrantLimits
	ids   *vecIDs
	pages map[[32]byte]string
	asn   map[string]uint32
	now   int64
	nodes map[string]*vecNode
}

type vecMark struct {
	name string
	src  netip.Addr
	id   holderID
}

type vecNode struct {
	w     *vecWorld
	tbl   *Table
	conns *Conns
	marks map[vecMark]bool
	cid   map[string]uint64
	cname map[uint64]string
}

func withDefaults(l vectors.GrantLimits) vectors.GrantLimits {
	// The defaults of the model, written out: its method is not exported.
	if l.GrantCap == 0 {
		l.GrantCap = 64
	}
	if l.NodeCap == 0 {
		l.NodeCap = 1000
	}
	if l.EntryConns == 0 {
		l.EntryConns = 256
	}
	if l.EndpointConns == 0 {
		l.EndpointConns = 2048
	}
	if l.NodeConns == 0 {
		l.NodeConns = 20000
	}
	return l
}

func newVecWorld(c *vectors.GrantCase) *vecWorld {
	w := &vecWorld{lim: withDefaults(c.Limits), ids: newVecIDs(), pages: map[[32]byte]string{},
		asn: map[string]uint32{}, nodes: map[string]*vecNode{}}
	for _, s := range c.Steps {
		for ip, a := range s.ASN {
			if _, seen := w.asn[ip]; !seen && a != 0 {
				w.asn[ip] = a
			}
		}
	}
	return w
}

func (w *vecWorld) node(name string) *vecNode {
	if name == "" {
		name = "n1"
	}
	if n := w.nodes[name]; n != nil {
		return n
	}
	const room = 1 << 30
	tl := DefaultLimits()
	tl.DefaultEndpointCap = w.lim.GrantCap
	tl.NodeHolders = w.lim.NodeCap
	tl.NodeForwarded = room // the model has no cap of forwarded holders on the node
	tl.EntryPerEndpoint = w.lim.EntryConns
	tl.EndpointOpen = w.lim.EndpointConns
	tl.NodeOpen = w.lim.NodeConns
	tl.ExitOpen = w.lim.NodeConns // every connection of a case leaves by one exit
	tl.EndpointSource, tl.OpenedLast30s = room, room
	tl.BlockEndpoint, tl.BlockNode = w.lim.EndpointConns, w.lim.NodeConns
	now := func() time.Time { return time.Unix(baseTime+w.now, 0) }
	n := &vecNode{w: w, tbl: NewTable(tl, now), conns: NewConns(tl, now, nil), marks: map[vecMark]bool{},
		cid: map[string]uint64{}, cname: map[uint64]string{}}
	w.nodes[name] = n
	return n
}

func (n *vecNode) connID(name string) uint64 {
	if id, ok := n.cid[name]; ok {
		return id
	}
	id := uint64(len(n.cid) + 1)
	n.cid[name], n.cname[id] = id, name
	return id
}

func (w *vecWorld) outcome(d vectors.GrantDecision) Outcome {
	o := Outcome{Kind: d.Kind, Dial: d.Dial}
	if d.Kind == 1 {
		o.Location = d.Loc
	} else if d.Page != "" {
		o.Page = sha256.Sum256([]byte(d.Page))
		w.pages[o.Page] = d.Page
	}
	return o
}

// allows is the join test of SC 10.3 with the live outcome as the offer, as the
// evaluator gives it: the same kind and dial host, a fixed location equal or the
// location inside the set the pick drew from, and for kind 2 the same page.
func (w *vecWorld) allows(d vectors.GrantDecision, live Outcome) bool {
	if d.Kind != live.Kind || d.Dial != live.Dial {
		return false
	}
	if d.Kind == 2 {
		return w.outcome(d).Page == live.Page
	}
	if d.Pick == "fixed" || d.Pick == "" {
		return d.Loc == live.Location
	}
	for _, l := range d.Eff {
		if l == live.Location {
			return true
		}
	}
	return false
}

func vecPick(p string) Pick {
	switch p {
	case "auto":
		return PickAuto
	case "random":
		return PickRandom
	}
	return PickFixed
}

func (n *vecNode) put(s *vectors.GrantStep) string {
	w := n.w
	d := s.D
	if d.Kind == 1 && s.Unsafe { // R9 is the caller's step 1, before the table
		return "refused:unsafe"
	}
	src := netip.MustParseAddr(s.Src)
	claim := s.Claim || s.ClaimID != ""
	var claimID [16]byte
	if claim {
		cid := s.ClaimID
		if cid == "" {
			cid = anonClaim
		}
		claimID = w.ids.id(cid)
	}
	h := Holder{Endpoint: w.ids.id(s.Ep), Client: w.ids.id(s.Client), Origin: w.ids.id(s.Origin), Claim: claimID,
		Account: w.ids.id(s.Acct), Open: s.Open, Widenable: d.Widenable, Pick: vecPick(d.Pick)}
	req := &PutReq{Name: []byte(s.Name), Source: src, ASN: w.asn[s.Src], Out: w.outcome(d), Holder: h,
		// A forwarded put is always validated: its sender offers only holders of validated sources.
		Validated:   !s.Plain || s.Origin != "",
		EndpointCap: w.lim.GrantCap, Privileged: claim,
		Joins: func(live Outcome) bool { return w.allows(d, live) }}
	res := n.tbl.Put(req)
	switch res.Verdict {
	case Ok:
		// A holder written again is a new holder to the judge: no earlier cause ended it.
		delete(n.marks, vecMark{s.Name, src, h.id()})
		return "ok"
	case Validate:
		return "validate"
	}
	return "refused:" + res.Reason
}

// entryText renders one entry the way the model's dump does, with every holder, and
// without a key. The caller holds the shard.
func (w *vecWorld) entryText(e *entry) string {
	var hs []string
	for i := range e.holders {
		h := &e.holders[i]
		s := w.ids.name(h.Endpoint)
		if h.Client != ([16]byte{}) {
			s += "/" + w.ids.name(h.Client)
		}
		if h.forwarded() {
			s += "@" + w.ids.name(h.Origin)
		}
		if h.Alone {
			s += "!alone"
		}
		hs = append(hs, s)
	}
	sort.Strings(hs)
	s := fmt.Sprintf("%s %s kind=%d", e.name, e.src, e.out.Kind)
	if e.out.Kind == 1 {
		s += fmt.Sprintf(" loc=%d", e.out.Location)
	} else if e.out.Page != ([32]byte{}) {
		s += " page=" + w.pages[e.out.Page]
	}
	if e.out.Dial != "" {
		s += " dial=" + e.out.Dial
	}
	return s + " holders=" + strings.Join(hs, ",")
}

func (n *vecNode) text(name string, src netip.Addr) string {
	sh := n.tbl.shard([]byte(name))
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if ns := sh.names[name]; ns != nil {
		if e := ns.bySrc[src]; e != nil {
			return n.w.entryText(e)
		}
	}
	return "?"
}

func vecWidth(s string) Width {
	switch s {
	case "prefix24":
		return WidthPrefix24
	case "carrier":
		return WidthCarrier
	}
	return WidthExact
}

func (n *vecNode) lookup(s *vectors.GrantStep) string {
	src := netip.MustParseAddr(s.Src)
	hit, ok := n.tbl.Lookup(src, s.ASN[s.Src], []byte(s.Name), vecWidth(s.Width))
	if !ok {
		return "none"
	}
	how := "widened"
	if hit.Via == WidthExact {
		how = "exact"
	}
	return how + " " + n.text(hit.Name, hit.EntrySrc)
}

// openReason names the refusals of the node the way the model does: the model has one
// cap of each kind where the node has a pool for each place.
var openReason = map[string]string{
	"entry_open": "entry_cap", "endpoint_open": "endpoint_cap", "node_open": "node_cap",
	"block_endpoint": "endpoint_cap", "block_node": "node_cap",
}

func (n *vecNode) open(s *vectors.GrantStep) string {
	src := netip.MustParseAddr(s.Src)
	hit, ok := n.tbl.Lookup(src, s.ASN[s.Src], []byte(s.Name), vecWidth(s.Width))
	if !ok {
		return "none"
	}
	var exits []string
	if hit.Out.Kind == KindRedirect {
		exits = []string{"e"}
	}
	cn, _, reason := n.conns.Admit(n.connID(s.ID), src, hit, exits, "s")
	if reason != "" {
		if r, ok := openReason[reason]; ok {
			reason = r
		}
		return "refused:" + reason
	}
	c, _ := n.conns.Get(cn.ID)
	if c.pl.shared {
		return "shared"
	}
	return "charged:" + n.w.ids.name(c.pl.acct) + "/" + n.w.ids.name(c.pl.ep)
}

// end applies one cause of 4.6 the way the dns judge does: a holder has ended when
// the image says so, which here is the cause, and the table drops the holders it
// names while the connection table closes those whose recorded holders have all
// ended.
func (n *vecNode) end(s *vectors.GrantStep) string {
	w := n.w
	ep := w.ids.id(s.Ep)
	claimMark := s.ClaimID
	if claimMark == "" {
		claimMark = anonClaim
	}
	claim := w.ids.id(claimMark)
	origin := w.ids.id(s.Origin)
	ends := func(name []byte, out Outcome, h *Holder) bool {
		switch s.Cause {
		case "hard_disabled", "record_gone", "ident_changed", "revocation_endpoint", "revocation_grants_by_endpoint":
			return h.Endpoint == ep
		case "claim_gone", "revocation_claim":
			return h.Endpoint == ep && h.Claim != ([16]byte{}) && h.Claim == claim
		case "authorized_lost":
			return h.Endpoint == ep && h.Open && h.Claim == ([16]byte{})
		case "origin_removed":
			return s.Origin != "" && h.Origin == origin
		case "never_proxied":
			return string(name) == s.Name && out.Kind == KindRedirect
		}
		return false // soft_disabled, a policy edit and a lost prefix end nothing
	}
	judge := func(name []byte, src netip.Addr, out Outcome, h *Holder) bool {
		k := vecMark{string(name), src, h.id()}
		if n.marks[k] {
			return true
		}
		if ends(name, out, h) {
			n.marks[k] = true
			return true
		}
		return false
	}
	n.tbl.Sweep(judge)
	ids := n.conns.JudgeConns(judge, n.tbl.Live)
	n.conns.Closed(ids, nil)
	var closed []string
	for _, id := range ids {
		closed = append(closed, n.cname[id])
	}
	sort.Strings(closed)
	if len(closed) == 0 {
		return "closed=-"
	}
	return "closed=" + strings.Join(closed, ",")
}

func (n *vecNode) sent(s *vectors.GrantStep) {
	w := n.w
	n.tbl.Sent([]byte(s.Name), netip.MustParseAddr(s.Src), w.ids.id(s.Ep), w.ids.id(s.Client), s.Result)
}

// dump is the state in the one line of the model: the entries with their outcome and
// holders, then the open connections with what each is charged to.
func (n *vecNode) dump() string {
	n.tbl.Sweep(func([]byte, netip.Addr, Outcome, *Holder) bool { return false }) // expires, as the model's dump does
	type line struct{ key, text string }
	var lines []line
	for i := range n.tbl.shards {
		sh := &n.tbl.shards[i]
		sh.mu.Lock()
		for _, ns := range sh.names {
			for _, e := range ns.bySrc {
				lines = append(lines, line{e.name + "|" + e.src.String(), n.w.entryText(e)})
			}
		}
		sh.mu.Unlock()
	}
	sort.Slice(lines, func(i, j int) bool { return lines[i].key < lines[j].key })
	var parts []string
	for _, l := range lines {
		parts = append(parts, l.text)
	}
	var cs []string
	n.conns.mu.Lock()
	for id, c := range n.conns.byID {
		who := "shared"
		if !c.pl.shared {
			who = n.w.ids.name(c.pl.acct) + "/" + n.w.ids.name(c.pl.ep)
		}
		cs = append(cs, n.cname[id]+":"+who)
	}
	n.conns.mu.Unlock()
	sort.Strings(cs)
	out := "-"
	if len(parts) != 0 {
		out = strings.Join(parts, " ; ")
	}
	if len(cs) != 0 {
		out += " | conns " + strings.Join(cs, ",")
	}
	return out
}

func (n *vecNode) stats(asn string) string {
	named, _ := n.tbl.Stats()
	var out []string
	for _, k := range []string{"exact", "prefix24_unique", "prefix24_shared", "carrier_unique", "carrier_shared", "miss"} {
		if v := named["a"+asn+"_"+k]; v != 0 {
			out = append(out, fmt.Sprintf("%s=%d", k, v))
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, " ")
}

// runNodeGrantCase is vectors.RunGrantCase with the node's table in the model's place.
func runNodeGrantCase(c *vectors.GrantCase) string {
	w := newVecWorld(c)
	for i := range c.Steps {
		s := &c.Steps[i]
		if s.T != nil {
			w.now = *s.T
		}
		n := w.node(s.Node)
		var got string
		switch s.Op {
		case "put":
			got = n.put(s)
		case "lookup":
			got = n.lookup(s)
		case "open":
			got = n.open(s)
		case "close":
			n.conns.Closed([]uint64{n.connID(s.ID)}, nil)
			continue
		case "end":
			got = n.end(s)
		case "sent":
			n.sent(s)
			continue
		case "state":
			got = n.dump()
		case "stats":
			got = n.stats(s.ID)
		case "tick":
			continue
		default:
			return fmt.Sprintf("step %d: unknown op %q", i, s.Op)
		}
		if got != s.Expect {
			return fmt.Sprintf("step %d (%s): got %q, want %q", i, s.Op, got, s.Expect)
		}
	}
	return ""
}

// vectorDivergences are the two cases where the reference model of shared/vectors
// disagrees with the spec and the node follows the spec. shared/ is not edited from
// the node, so each is pinned here to the exact step where it first differs; the test
// fails when the model is fixed, which is the signal to delete the entry.
//
//   - g-006: p4b-proxy 4.2 step 3 lets only a holder of the account that holds a
//     kind 2 entry join it (a Branded page and its key are of one account), but the
//     model lets another account's holder join the same page.
//   - g-027: p4b-proxy 5.4 gives the shared part of a pool to a source by the share
//     rule (one more only below an eighth of the free room), but the model has a bare
//     count. With node_conns 8 the shared part is 4 places, and by the rule one source
//     holds one of them.
//
// Both rules have a test of their own against the node (table_test.go
// TestBlockPageEntryIsOfOneAccount, conns_test.go TestSharedConnectionOfOneSourceFollowsTheShareRule).
var vectorDivergences = map[string]string{
	"g-006": `step 1 (put): got "refused:collision", want "ok"`,
	"g-027": `step 3 (open): got "refused:exit_open", want "shared"`,
}

func TestGrantVectorsThroughTheNodeTable(t *testing.T) {
	g, err := vectors.ReadGroup("grants")
	if err != nil {
		t.Fatal(err)
	}
	var cases []vectors.GrantCase
	if err := json.Unmarshal(g.Cases, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("the grants group holds no case")
	}
	seen := map[string]bool{}
	for i := range cases {
		c := &cases[i]
		seen[c.ID] = true
		t.Run(c.ID, func(t *testing.T) {
			msg := runNodeGrantCase(c)
			if want, pinned := vectorDivergences[c.ID]; pinned {
				if msg != want {
					t.Errorf("pinned divergence changed: got %q, want %q (if the model was fixed, delete the entry)", msg, want)
				}
				return
			}
			if msg != "" {
				t.Errorf("%s\n  case: %s", msg, c.Why)
			}
		})
	}
	for id := range vectorDivergences {
		if !seen[id] {
			t.Errorf("vectorDivergences names %q, which is not a case of the group", id)
		}
	}
}
