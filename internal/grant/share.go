package grant

import (
	"container/heap"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Connections that a client reuses (p4b-proxy 5.7, T-404-proxy-grant-1).
//
// proxy judges the name of the first ClientHello and then copies bytes. A browser sends a second
// https name down the same HTTP/2 connection when that name resolves to the same address and the
// certificate covers it (RFC 9113 9.1.1), and every redirected name and every Branded block of a
// node is PROXY_IP. So a connection carries more than the name it was judged for. This file keeps,
// for each (Endpoint, client, source, family), the open connections of port 443 and the answers the
// client may still have cached, and says when a page is withheld (rule 1), which connections a
// Safe Search name ends (rule 2), which get an end time and which get no verdict at all (rule 3).
// A refusal of rule 3 closes a site that works, so it must not happen at all where the policy can
// tell, and once where it cannot. The policy tells: the glue gives a page only where it blocks or
// does not redirect the site as a whole (Reuse.NoPage; dns pageStands), so a blocked tracker under a
// site that works puts our address in no cache, and unrelated sites' blocked names of Google and
// Meta need the customer to have named them (PageKept). Where a blocked and a redirected name of a
// family meet all the same, the client gets no page of the family for days (marks.go).
// All of it is under Conns.mu, so a check, its note and an admission cannot pass each other.
//
// Nothing here ever crosses Endpoints: a query of one tenant must not close or hide anything of
// another.

const (
	// ReuseTTL is the longest a page answer and an answer with a dial host may be cached, in
	// seconds (rule 4): the end time that rule 3 sets for them is then at most two minutes away.
	ReuseTTL = 60
	// noteExtra is how much longer than its TTL a client may keep an answer: a browser keeps one up
	// to about a minute whatever its TTL says (from knowledge, not measured).
	noteExtra = time.Minute
	// noteNames is how many names a key notes; past that one more time stands for all others.
	noteNames = 8
	// markLife is how long a family stays without pages after its two kinds of name have met,
	// counted from its last redirected answer. It is days and not a Grant's life: a site used in
	// the morning and in the evening, or once a week, would otherwise be refused at each visit.
	markLife = 7 * 24 * time.Hour
)

type shareKey struct {
	ep, client [16]byte
	family     string
}

// share is what one key has. The source is inside it and no part of the map's key, because with a
// grant_width wider than exact a Grant of one source serves others (SetWidth), and those are then
// compared as Table.Probe matches them.
type share struct {
	conns map[*Conn]struct{} // open kind 1 connections of port 443 that one of its holders is of
	notes map[netip.Addr]*noteSet
}

type noteKind uint8

const (
	noteOrdinary noteKind = iota // a Redirect
	notePage                     // a Branded page
	noteStrict                   // a Redirect with a dial host: Safe Search, Restricted YouTube
)

func noteKindOf(o Outcome) noteKind {
	switch {
	case o.Kind == KindBlockPage:
		return notePage
	case o.Dial != "":
		return noteStrict
	}
	return noteOrdinary
}

// note is one answer a client may still hold.
type note struct {
	name  string // canonical wire
	dial  string // of a strict one
	kind  noteKind
	until time.Time
}

// source is a client address as the width in force sees it (4.3).
type source struct {
	addr netip.Addr
	asn  uint32
}

// noteSet is the notes of one key and source.
type noteSet struct {
	key   shareKey
	src   source
	names []note
	// The names that did not fit, one time for each thing they can do. They are apart because a
	// ninth ordinary name is common (a Default Rule of Redirect), and it must hide a page and
	// never end or refuse a connection.
	other       time.Time // an ordinary or strict name: withholds a page (rule 1)
	otherPage   time.Time // a page: refuses a sibling connection (rule 3)
	otherStrict time.Time // a strict name of an unknown host: an end time (rule 3)
	last        time.Time // the latest end of anything here: when the set can go
	at          int       // position in the heap
}

// put writes a note; a newer answer for a name replaces its note, of whatever kind. The same
// decision answered again with a shorter TTL keeps the later end: every device behind one address
// shares the note, and one of them may still hold the older answer.
func (s *noteSet) put(n note, now time.Time) {
	for _, o := range s.names {
		if o.name == n.name && o.kind == n.kind && o.dial == n.dial && o.until.After(n.until) {
			n.until = o.until
		}
	}
	s.names = slices.DeleteFunc(s.names, func(o note) bool { return o.name == n.name || !o.until.After(now) })
	if len(s.names) >= noteNames && n.kind != noteOrdinary {
		// An ordinary note is all the same as a time (rule 1 asks no more of it), so it makes
		// room for one whose kind and host rule 3 reads.
		if i := slices.IndexFunc(s.names, func(o note) bool { return o.kind == noteOrdinary }); i >= 0 {
			s.spill(s.names[i])
			s.names = slices.Delete(s.names, i, i+1)
		}
	}
	if len(s.names) < noteNames {
		s.names = append(s.names, n)
	} else {
		s.spill(n)
	}
	s.keep(n.until)
}

// keep makes the set last until t at least.
func (s *noteSet) keep(t time.Time) {
	if t.After(s.last) {
		s.last = t
	}
}

// pageLive says that the client may hold our address for a blocked name other than name.
func (s *noteSet) pageLive(name string, now time.Time) bool {
	return s.otherPage.After(now) || slices.ContainsFunc(s.names, func(n note) bool {
		return n.kind == notePage && n.name != name && n.until.After(now)
	})
}

// spill keeps what is left of a note that has no place among the names: its end.
func (s *noteSet) spill(n note) {
	later := func(t *time.Time) {
		if n.until.After(*t) {
			*t = n.until
		}
	}
	switch n.kind {
	case notePage:
		later(&s.otherPage)
	case noteStrict:
		later(&s.other)
		later(&s.otherStrict)
	default:
		later(&s.other)
	}
}

// noteQueue orders the sets by the end of their last note, so that Tick drops what has run out
// without walking the keys of the whole node.
type noteQueue []*noteSet

func (q noteQueue) Len() int           { return len(q) }
func (q noteQueue) Less(i, j int) bool { return q[i].last.Before(q[j].last) }
func (q noteQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i]; q[i].at, q[j].at = i, j }
func (q *noteQueue) Push(x any)        { s := x.(*noteSet); s.at = len(*q); *q = append(*q, s) }
func (q *noteQueue) Pop() any {
	old := *q
	n := len(old)
	s := old[n-1]
	old[n-1] = nil
	*q = old[:n-1]
	return s
}

// The hosts of Google that enforce one another. A connection to one of them that is reused for a
// name of another still gets what that name asks for, so neither ends the other; without this,
// Safe Search and Restricted YouTube together would end each other's connections about once a
// minute. forcesafesearch.google.com and restrict.youtube.com are one address (216.239.38.120,
// looked up 2026-12-24), and it cannot tell by which of the two names it was reached.
// restrictmoderate.youtube.com (216.239.38.119) asks for less of YouTube, and whether it applies
// Safe Search to a Google name is not known.
const (
	dialSafeSearch       = "\x0fforcesafesearch\x06google\x03com\x00"
	dialRestrict         = "\x08restrict\x07youtube\x03com\x00"
	dialRestrictModerate = "\x10restrictmoderate\x07youtube\x03com\x00"
)

// covers says that a connection dialled to the safe host conn (empty for none) gives a name whose
// safe host is want what it asks for. It is not symmetric: the strict address covers the moderate
// one and not the other way round.
func covers(conn, want string) bool {
	if conn == want {
		return true
	}
	return (conn == dialSafeSearch || conn == dialRestrict) &&
		(want == dialSafeSearch || want == dialRestrict || want == dialRestrictModerate)
}

// sourceOf asks for the ASN under the carrier width alone, the only one that compares it: the
// lookup runs under the node-wide lock. What was kept before a change to that width has none and is
// compared by address until it ends.
func (c *Conns) sourceOf(a netip.Addr) source {
	s := source{addr: a}
	if c.width == WidthCarrier && c.asnOf != nil {
		s.asn = c.asnOf(a)
	}
	return s
}

// near says that a Grant of one of the two sources can serve the other under the width in force, as
// Table.Probe matches them: the address itself, its IPv4 /24, or its ASN when that is known.
func (c *Conns) near(a, b source) bool {
	if a.addr == b.addr {
		return true
	}
	switch c.width {
	case WidthPrefix24:
		p, ok := prefix24(a.addr)
		q, both := prefix24(b.addr)
		return ok && both && p == q
	case WidthCarrier:
		return a.asn != 0 && a.asn == b.asn
	}
	return false
}

// eachSet calls f for the note sets a query or an admission of src reads.
func (c *Conns) eachSet(s *share, src source, f func(*noteSet)) {
	if c.width == WidthExact {
		if ns := s.notes[src.addr]; ns != nil {
			f(ns)
		}
		return
	}
	for _, ns := range s.notes {
		if c.near(ns.src, src) {
			f(ns)
		}
	}
}

// holdsPage is rule 1's question: is there a way for the client to carry the page's name to a
// site? An open connection, or a cached answer of another name that could still open one. The
// name's own note does not count: a connection from it would be seen as an open one.
func (c *Conns) holdsPage(s *share, name string, src source, now time.Time) bool {
	for cn := range s.conns {
		if c.near(source{cn.EntrySrc, cn.asn}, src) {
			return true
		}
	}
	held := false
	c.eachSet(s, src, func(ns *noteSet) {
		held = held || ns.other.After(now) || slices.ContainsFunc(ns.names, func(n note) bool {
			return n.name != name && n.kind != notePage && n.until.After(now)
		})
	})
	return held
}

// own is the end of the live note of the same answer, or zero.
func (c *Conns) own(s *share, name, dial string, kind noteKind, src source, now time.Time) (end time.Time) {
	c.eachSet(s, src, func(ns *noteSet) {
		for _, n := range ns.names {
			if n.name == name && n.kind == kind && n.dial == dial && n.until.After(now) && n.until.After(end) {
				end = n.until
			}
		}
	})
	return end
}

// against is rule 3's question for a connection that is open already: until when may the client
// hold the address of a name that this connection must not carry. Zero is none. A live page note
// counts here only for a connection that a rebuild found: a new one gets no verdict at all
// (pageHeld).
func (c *Conns) against(s *share, cn *Conn, now time.Time) (end time.Time) {
	later := func(t time.Time) {
		if t.After(now) && t.After(end) {
			end = t
		}
	}
	c.eachSet(s, source{cn.EntrySrc, cn.asn}, func(ns *noteSet) {
		later(ns.otherPage)
		later(ns.otherStrict)
		for _, n := range ns.names {
			if n.kind == notePage || n.kind == noteStrict && !covers(cn.Out.Dial, n.dial) {
				later(n.until)
			}
		}
	})
	return end
}

// markLocked remembers that a blocked name and a redirected one of the family are both in use by
// this client. The pages already noted still refuse until their notes end, at most two minutes;
// after that no page is noted again. Without this, a blocked name that is asked while the
// redirected site is idle writes a new page note each time, and the site never opens. No bound is
// asked here: the page that made this mark was given while there was room (marks.go).
func (c *Conns) markLocked(k shareKey, acct [16]byte, now time.Time) {
	c.marks.set(k, acct, now.Add(markLife))
}

// pageHeld is rule 3 for a page: the client may hold our address for a blocked name, and would send
// that name down the connection it opens next for a sibling one. An end time would leave it open
// for as long as the answer is held, so the connection gets no verdict instead. The family is then
// marked, so that this is not repeated.
func (c *Conns) pageHeld(h *Hit, now time.Time) bool {
	// Rule 6: a connection that another tenant may be using is not refused for this one.
	if h.Out.Kind != KindRedirect || h.Cleartext || len(h.Holders) == 0 || !allOf(h.Holders, h.More, h.Holders[0].Endpoint) {
		return false
	}
	family, from := Family([]byte(h.Name)), c.sourceOf(h.EntrySrc)
	held := false
	for i := range h.Holders {
		k := shareKey{h.Holders[i].Endpoint, h.Holders[i].Client, family}
		s := c.shares[k]
		if s == nil {
			continue
		}
		live := false
		c.eachSet(s, from, func(ns *noteSet) { live = live || ns.pageLive(h.Name, now) })
		if live {
			held = true
			c.markLocked(k, h.Holders[i].Account, now)
		}
	}
	return held
}

// allOf is rule 6: every recorded holder of a connection is of ep, and none was left out. A
// connection that another tenant may be using is never ended or refused, and gets no end time.
func allOf(holders []Holder, more bool, ep [16]byte) bool {
	if more || len(holders) == 0 {
		return false
	}
	for i := range holders {
		if holders[i].Endpoint != ep {
			return false
		}
	}
	return true
}

func (cn *Conn) onlyOf(ep [16]byte) bool { return allOf(cn.Holders, cn.More, ep) }

// SetWidth tells the table how far a Grant of one source serves others (grant_width, 4.3): 5.7
// compares sources the same way. asnOf is the GeoIP of the carrier width; nil means no ASN is
// known.
//
// Every query that got a Grant calls it, before the answer leaves, and the width changes only with
// the node's config: an unchanged width returns without the node-wide lock (T404-SEC-1). Functions
// cannot be compared, so asnOf is taken when the width changes or when there was none before; a
// caller hands in the same lookup each time.
func (c *Conns) SetWidth(w Width, asnOf func(netip.Addr) uint32) {
	key := uint32(w) << 1
	if asnOf != nil {
		key |= 1
	}
	if c.widthKey.Load() == key {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.width, c.asnOf = w, asnOf
	c.widthKey.Store(key)
}

func (c *Conns) shareLocked(k shareKey) *share {
	s := c.shares[k]
	if s == nil {
		s = &share{conns: map[*Conn]struct{}{}, notes: map[netip.Addr]*noteSet{}}
		c.shares[k] = s
	}
	return s
}

func (c *Conns) tidyLocked(k shareKey, s *share) {
	if len(s.conns) == 0 && len(s.notes) == 0 {
		delete(c.shares, k)
	}
}

// indexLocked enters an admitted connection under each of its holders and judges it by rule 3. A
// connection of port 80 is left out: a browser does not reuse a cleartext connection for another
// host.
func (c *Conns) indexLocked(cn *Conn, now time.Time) {
	if cn.pl.kind != KindRedirect || cn.Cleartext || len(cn.Holders) == 0 {
		return
	}
	family := Family([]byte(cn.Name))
	cn.asn = c.sourceOf(cn.EntrySrc).asn
	var end time.Time
	for i := range cn.Holders {
		k := shareKey{cn.Holders[i].Endpoint, cn.Holders[i].Client, family}
		s := c.shareLocked(k)
		if _, in := s.conns[cn]; in {
			continue
		}
		s.conns[cn] = struct{}{}
		cn.keys = append(cn.keys, k)
		if t := c.against(s, cn, now); t.After(end) {
			end = t
		}
	}
	if !end.IsZero() && cn.onlyOf(cn.Holders[0].Endpoint) {
		cn.endAt = end
		c.ending[cn] = struct{}{}
	}
}

func (c *Conns) unindexLocked(cn *Conn) {
	for _, k := range cn.keys {
		if s := c.shares[k]; s != nil {
			delete(s.conns, cn)
			c.tidyLocked(k, s)
		}
	}
	cn.keys = nil
	delete(c.ending, cn)
}

// dueLocked drops the note sets and the marks that have run out and returns the connections whose end time has
// come, each once.
func (c *Conns) dueLocked(now time.Time) []uint64 {
	c.marks.expire(now)
	for len(c.noteQ) > 0 && !c.noteQ[0].last.After(now) {
		ns := heap.Pop(&c.noteQ).(*noteSet)
		if s := c.shares[ns.key]; s != nil {
			delete(s.notes, ns.src.addr)
			c.tidyLocked(ns.key, s)
		}
	}
	var due []uint64
	for cn := range c.ending {
		if !cn.endAt.After(now) {
			due = append(due, cn.ID)
			delete(c.ending, cn)
		}
	}
	slices.Sort(due)
	return due
}

// Reuse is what 5.7 has to know about one answer of a query that was given a Grant.
type Reuse struct {
	Endpoint, Client [16]byte
	Account          [16]byte   // of the Endpoint: a mark counts in its share
	Source           netip.Addr // the query's: the Grant is stored under it
	Name             []byte     // canonical wire
	Out              Outcome    // the stored one
	TTL              uint32     // of the answer, seconds
	Validated        bool       // the source of the query
	// NoPage says that the policy gives no page for this name, whatever is open or cached (dns
	// pageStands).
	NoPage bool
}

// PageKept is the part of that which the name alone and the stage of its decision tell. Google and
// Meta serve many domains with one certificate, and unrelated sites load blocked names of theirs (a
// tracker, a font, an embedded widget) where nobody sees a page, while the note of that page refuses
// the connections of the family (rule 3). There a page is given only for a name the customer named;
// a filter list or a Default Rule blocks with 0.0.0.0, so the client never holds our address for
// the name.
func PageKept(wire []byte, named bool) bool { return named || !manyDomains(Family(wire)) }

// manyDomains says that the family is one of the two operators whose names unrelated sites load.
func manyDomains(family string) bool { return family == googleFamily || family == metaFamily }

// ReuseResult is what the answer has to do.
type ReuseResult struct {
	Withhold bool     // the refused form in place of the page (rule 1); the Grant stands
	Validate bool     // TC=1: a source that is not validated, with nothing left to answer from (rule 5)
	Cap      uint32   // a TTL the answer must not pass (rule 5); 0 is none
	End      []uint64 // connections to end before the answer leaves (rule 2)
}

// Answered applies rules 1, 2 and 5 to an answer and notes it, in one step under the lock.
func (c *Conns) Answered(r *Reuse) (res ReuseResult) {
	kind := noteKindOf(r.Out)
	k := shareKey{r.Endpoint, r.Client, Family(r.Name)}
	name := string(r.Name)
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	s := c.shares[k]
	from := c.sourceOf(r.Source)
	if kind == notePage && (r.NoPage || c.marks.live(k, now) || s != nil && c.holdsPage(s, name, from, now) ||
		c.marksFullLocked(k, r.Account)) {
		c.cnt("page_withheld")
		res.Withhold = true
		return res
	}
	if !r.Validated && kind != noteOrdinary {
		// Rule 5: a forged source writes no page or strict note and ends nothing, or anyone could
		// cut a customer's connections. A page or a strict answer is given only inside a note that
		// a validated query wrote, so that the note still covers what this answer puts into a
		// cache. An ordinary answer is noted whoever asked: its note ends and refuses nothing, it
		// can only withhold a page, whose name stays blocked, and without it a client of plain DNS
		// with no cookie would cache our address for a sibling name that rule 1 knows nothing of.
		var left time.Duration
		if s != nil {
			if end := c.own(s, name, r.Out.Dial, kind, from, now); !end.IsZero() {
				left = end.Sub(now)
			}
		}
		if secs := int64((left - noteExtra) / time.Second); secs >= 1 {
			res.Cap = uint32(min(secs, ReuseTTL))
		} else {
			res.Validate = true
		}
		return res
	}
	if s == nil {
		s = c.shareLocked(k)
	}
	n := note{name: name, dial: r.Out.Dial, kind: kind, until: now.Add(time.Duration(r.TTL)*time.Second + noteExtra)}
	if ns := s.notes[r.Source]; ns != nil {
		ns.put(n, now)
		heap.Fix(&c.noteQ, ns.at)
	} else {
		ns = &noteSet{key: k, src: from}
		ns.put(n, now)
		s.notes[r.Source] = ns
		heap.Push(&c.noteQ, ns)
	}
	if kind != notePage {
		// A redirected answer beside a live page marks the family, and renews a mark. A forged
		// source makes none.
		met := c.marks.live(k, now)
		if !met && r.Validated {
			c.eachSet(s, from, func(ns *noteSet) { met = met || ns.pageLive(name, now) })
		}
		if met {
			c.markLocked(k, r.Account, now)
		}
	}
	if kind == noteStrict {
		for cn := range s.conns {
			if c.near(source{cn.EntrySrc, cn.asn}, from) && !covers(cn.Out.Dial, r.Out.Dial) && cn.onlyOf(r.Endpoint) {
				res.End = append(res.End, cn.ID)
			}
		}
		slices.Sort(res.End)
	}
	return res
}

// marksFullLocked is the last question of rule 1: a page that is given may have to be marked, so
// none is given where the mark would not fit.
func (c *Conns) marksFullLocked(k shareKey, acct [16]byte) bool {
	full := !c.marks.room(k, acct)
	if full {
		c.cnt("marks_full")
	}
	return full
}

// ---- families

// A family that one certificate spreads over several domains is named by its main domain, the one
// whose decision stands for the site (dns pageStands).
const (
	googleFamily   = "google.com"
	metaFamily     = "facebook.com"
	whatsappFamily = "whatsapp.com"
	bingFamily     = "bing.com"
	// Instagram's is its own: the certificate of its CDN names instagram.com, and none of
	// facebook.com.
	instagramFamily = "instagram.com"
)

// The domains that share a certificate, read from the live ones on 2026-12-24 with openssl. The
// Google ones are those of the certificates that have names of one another: of google.com (also
// served for www.youtube.com), of googleapis.com and www.googleapis.com, of Analytics and Tag
// Manager, of googleusercontent.com, of the ad hosts, of doubleclick.net, of gvt2.com and of
// Blogger's and AdMob's country domains (those two by label, in Family). A certificate of Google's
// that is not reached from these, and another operator's than the ones below, is not here. A domain
// too many costs a page not shown or a connection opened again; one too few leaves that pair open.
//
// Bing's certificate also names single hosts under microsoft.com, live.com, msn.com and
// office.net. Those domains are left out: they are large, and each search name would end every
// connection of theirs (rule 2).
var oneCertificate = func() map[string]string {
	m := map[string]string{}
	add := func(family, domains string) {
		for _, d := range strings.Fields(domains) {
			m[d] = family
		}
	}
	add(googleFamily, `
		youtube.com youtu.be yt.be youtube-nocookie.com youtubekids.com youtubeeducation.com ytimg.com
		gstatic.com android.com ai.android bdn.dev g.co goo.gl gvt1.com gvt2.com gvt3.com
		googlecommerce.com urchin.com google-analytics.com`)
	add(googleFamily, `
		googleapis.com cloudendpointsapis.com youtube-3rd-party.com bg-call-donation.goog bg-call-donation-alpha.goog
		bg-call-donation-canary.goog bg-call-donation-dev.goog`)
	add(googleFamily, `
		googletagmanager.com googleoptimize.com app-measurement.com app-analytics-services.com
		app-analytics-services-att.com fps.goog`)
	add(googleFamily, `
		googleusercontent.com ggpht.com googledrive.com googleweblight.com doubleclickusercontent.com
		blogspot.com translate.goog usercontent.goog`)
	add(googleFamily, `
		doubleclick.net googleadservices.com googlesyndication.com googletagservices.com
		invitemedia.com admob.com mediation.goog mediation-att.goog
		2mdn.net cc-dt.com doubleclick.com`)
	add(metaFamily, "facebook.net fbcdn.net fbsbx.com messenger.com")
	add(whatsappFamily, "whatsapp.net wa.me")
	add(bingFamily, "bingapis.com bing.net")
	add(instagramFamily, "cdninstagram.com igsonar.com")
	return m
}()

// Family is the site of a name for 5.7: its registrable domain by the ICANN part of the public
// suffix list alone, so a private suffix such as github.io is one domain (one certificate
// *.github.io covers its customers), with every google.<suffix> and the lists above made one. It is
// written with dots and is a domain name: the main one of the family. blogspot.<suffix> and
// admob.<suffix> are of Google too: its certificates name dozens of their country domains.
func Family(wire []byte) string {
	name := dotted(wire)
	suffix, icann := publicsuffix.PublicSuffix(name)
	for !icann {
		i := strings.IndexByte(suffix, '.')
		if i < 0 {
			break // a top level the list does not know
		}
		suffix, icann = publicsuffix.PublicSuffix(suffix[i+1:])
	}
	rest, under := strings.CutSuffix(name, "."+suffix)
	if !under {
		return name
	}
	label := rest[strings.LastIndexByte(rest, '.')+1:]
	switch label {
	case "google", "blogspot", "admob":
		return googleFamily
	}
	domain := label + "." + suffix
	if f, ok := oneCertificate[domain]; ok {
		return f
	}
	return domain
}

// dotted writes a canonical wire name (lower case already) as labels with dots.
func dotted(wire []byte) string {
	var b strings.Builder
	for i := 0; i < len(wire) && wire[i] != 0; i += 1 + int(wire[i]) {
		if i > 0 {
			b.WriteByte('.')
		}
		b.Write(wire[i+1 : min(i+1+int(wire[i]), len(wire))])
	}
	return b.String()
}
