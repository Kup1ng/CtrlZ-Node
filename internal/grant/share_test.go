package grant

// The rules of p4b-proxy 5.7 on their own (T-404-proxy-grant-1); internal/dns/reuse_test.go has
// them across the real proxy with an HTTP/2 client.

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// wireName writes a dotted name as canonical wire.
func wireName(s string) []byte {
	var b []byte
	for _, l := range strings.Split(s, ".") {
		b = append(append(b, byte(len(l))), l...)
	}
	return append(b, 0)
}

// Mutations: the private suffixes of the list used (a.github.io and b.github.io two); a list left
// out or emptied; google taken only under .com; a domain of one of the certificates missing.
func TestFamily(t *testing.T) {
	for name, want := range map[string]string{
		"a.github.io": "github.io", "b.github.io": "github.io", "github.io": "github.io",
		"a.co.uk": "a.co.uk", "www.b.co.uk": "b.co.uk",
		"open.site.test": "site.test", "localhost": "localhost", "com": "com",
		"www.google.com": googleFamily, "google.de": googleFamily, "mail.google.co.uk": googleFamily,
		"www.youtube.com": googleFamily, "i.ytimg.com": googleFamily, "fonts.gstatic.com": googleFamily,
		"www.facebook.com": metaFamily, "x.fbcdn.net": metaFamily,
		"wa.me": whatsappFamily, "web.whatsapp.com": whatsappFamily, "mmg.whatsapp.net": whatsappFamily,
		"www.bing.com": bingFamily, "www.bingapis.com": bingFamily, "a.api.bing.net": bingFamily,
		"x.cloudendpointsapis.com": googleFamily, "beacons.gvt3.com": googleFamily, "ad.doubleclick.com": googleFamily,
		"s0.2mdn.net": googleFamily, "ad.cc-dt.com": googleFamily,
		"a.blogspot.co.uk": googleFamily, "blogspot.de": googleFamily, "www.admob.co.in": googleFamily,
		"blogspot.example.com": "example.com", "notblogspot.com": "notblogspot.com",
		"scontent.cdninstagram.com": instagramFamily, "x.igsonar.com": instagramFamily, "www.instagram.com": instagramFamily,
		"notgoogle.com": "notgoogle.com", "google.example.com": "example.com",
		"clients4.google.com": googleFamily, "upload.youtube.com": googleFamily,
		"www.youtubekids.com": googleFamily, "www.youtubeeducation.com": googleFamily, "yt.be": googleFamily,
		"redirector.gvt1.com": googleFamily, "beacons.gvt2.com": googleFamily, "googlecommerce.com": googleFamily,
		"urchin.com": googleFamily, "x.youtube-3rd-party.com": googleFamily, "www.googleapis.com": googleFamily,
		"www.googletagmanager.com": googleFamily, "app-measurement.com": googleFamily, "yt3.ggpht.com": googleFamily,
		"lh3.googleusercontent.com": googleFamily, "a.blogspot.com": googleFamily, "x.translate.goog": googleFamily,
		"googleads.g.doubleclick.net": googleFamily, "pagead2.googlesyndication.com": googleFamily,
		"www.googleadservices.com": googleFamily,
	} {
		if got := Family(wireName(name)); got != want {
			t.Errorf("Family(%s) = %q, want %q", name, got, want)
		}
	}
}

// Every name of Google or YouTube that Safe Search or Restricted YouTube rewrites
// (catalog-data/base/rewrites.json, which this repository does not hold) is of Google's family, or
// a strict answer for it would leave a sibling connection open.
//
// Mutations: googleapis.com or youtube-nocookie.com left out of the list; google taken only under
// some suffixes.
func TestEveryRewrittenNameOfGoogleIsOfItsFamily(t *testing.T) {
	suffixes := strings.Fields(`
		ad ae al am as at az ba be bf bg bi bj bs bt by ca cat cd cf cg ch ci cl cm cn co.ao co.bw co.ck
		co.cr co.id co.il co.in co.jp co.ke co.kr co.ls co.ma co.mz co.nz co.th co.tz co.ug co.uk co.uz co.ve
		co.vi co.za co.zm co.zw com com.af com.ag com.ai com.ar com.au com.bd com.bh com.bn com.bo com.br
		com.bz com.co com.cu com.cy com.do com.ec com.eg com.et com.fj com.gh com.gi com.gt com.hk com.jm
		com.kh com.kw com.lb com.ly com.mm com.mt com.mx com.my com.na com.ng com.ni com.np com.om com.pa
		com.pe com.pg com.ph com.pk com.pr com.py com.qa com.sa com.sb com.sg com.sl com.sv com.tj com.tr
		com.tw com.ua com.uy com.vc com.vn cv cz de dj dk dm dz ee es fi fm fr ga ge gg gl gm gr gy hn hr ht
		hu ie im iq is it je jo kg ki kz la li lk lt lu lv md me mg mk ml mn mu mv mw ne nl no nr nu pl pn ps
		pt ro rs ru rw sc se sh si sk sm sn so sr st td tg tl tm tn to tt vg vu ws`)
	if len(suffixes) != 189 {
		t.Fatalf("%d suffixes", len(suffixes))
	}
	rewritten := []string{"m.youtube.com", "www.youtube.com", "www.youtube-nocookie.com",
		"youtube.googleapis.com", "youtubei.googleapis.com"}
	for _, s := range suffixes {
		rewritten = append(rewritten, "www.google."+s)
	}
	for _, name := range rewritten {
		if got := Family(wireName(name)); got != googleFamily {
			t.Errorf("Family(%s) = %q", name, got)
		}
	}
}

// Names of one certificate that are of different domains: what a connection for one carries, rules 1
// and 2 read for the other.
//
// Mutation: googleapis.com or youtubekids.com a family of its own.
func TestOneCertificateOfGoogleIsOneSite(t *testing.T) {
	// Restricted YouTube's API name ends the redirected connections of other domains of the
	// googleapis certificate.
	cs, _ := newConns(newClock(), nil)
	api := open(t, cs, 1, "clients4.google.com", ordinary)
	up := open(t, cs, 2, "upload.youtube.com", ordinary)
	got := answered(cs, "youtubei.googleapis.com", Outcome{Kind: KindRedirect, Location: 1,
		Dial: string(wireName("restrict.youtube.com"))}, 60).End
	if !slices.Equal(got, []uint64{api.ID, up.ID}) {
		t.Fatalf("ends %v, want %d and %d", got, api.ID, up.ID)
	}
	// A blocked name of the google.com certificate with a connection of another domain of it open.
	cs, _ = newConns(newClock(), nil)
	open(t, cs, 1, "www.youtube.com", ordinary)
	if !answered(cs, "www.youtubekids.com", page, 60).Withhold {
		t.Fatal("a page with a connection of the same certificate open")
	}
}

var (
	safeDial = string(wireName("safe.site.test"))
	ordinary = Outcome{Kind: KindRedirect, Location: 1}
	strict   = Outcome{Kind: KindRedirect, Location: 1, Dial: safeDial}
	page     = Outcome{Kind: KindBlockPage}
)

func answered(cs *Conns, name string, out Outcome, ttl uint32, mod ...func(*Reuse)) ReuseResult {
	r := &Reuse{Endpoint: ep(1), Source: srcA, Name: wireName(name), Out: out, TTL: ttl, Validated: true}
	for _, f := range mod {
		f(r)
	}
	return cs.Answered(r)
}

// open admits a connection of port 443 for a name of endpoint 1.
func open(t *testing.T, cs *Conns, id uint64, name string, out Outcome, mod ...func(*Hit)) *Conn {
	t.Helper()
	h := hit(wireName(name), srcA, out, holder(1, 1))
	for _, f := range mod {
		f(&h)
	}
	cn, _, why := cs.Admit(id, srcA, h, []string{"e1"}, "127.0.0.20:20001")
	if why != "" {
		t.Fatalf("admit %s: %s", name, why)
	}
	return cn
}

// Mutations: the name's own note counted; a page note counted against a page; the client or the
// source left out of the key; the notes past the eighth dropped; a note that never runs out.
func TestAPageIsWithheldOnlyByWhatCouldCarryItsName(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	answered(cs, "blocked2.site.test", page, 60)
	if answered(cs, "blocked.site.test", page, 60).Withhold {
		t.Fatal("a page note counted against a page")
	}
	cs, _ = newConns(c, nil)
	answered(cs, "open.site.test", ordinary, 60)
	if answered(cs, "open.site.test", page, 60).Withhold {
		t.Fatal("the name's own note withheld its page")
	}
	// A fresh table: no page was noted, so no mark of 5.7 keeps the page withheld below.
	cs, counts := newConns(c, nil)
	answered(cs, "other.site.test", ordinary, 60)
	if !answered(cs, "blocked.site.test", page, 60).Withhold {
		t.Fatal("a sibling answer did not withhold the page")
	}
	if counts["page_withheld"] != 1 {
		t.Fatalf("page_withheld %d", counts["page_withheld"])
	}
	for label, mod := range map[string]func(*Reuse){
		"another source":   func(r *Reuse) { r.Source = netip.MustParseAddr("192.0.2.11") },
		"another client":   func(r *Reuse) { r.Client = ep(7) },
		"another Endpoint": func(r *Reuse) { r.Endpoint = ep(2) },
	} {
		if answered(cs, "blocked.site.test", page, 60, mod).Withhold {
			t.Errorf("%s saw the note", label)
		}
	}
	if answered(cs, "blocked.site.org", page, 60).Withhold {
		t.Error("another site saw the note")
	}
	// TTL and the minute a browser may add: the note holds until then and not after.
	c.advance(119 * time.Second)
	if !answered(cs, "blocked.site.test", page, 60).Withhold {
		t.Fatal("the note ended early")
	}
	c.advance(2 * time.Second)
	cs.Tick()
	if answered(cs, "blocked.site.test", page, 60).Withhold {
		t.Fatal("the note did not run out")
	}

	// Past eight names one time stands for the rest, of which the page's own could be one.
	c.advance(time.Hour)
	cs.Tick()
	for i := range noteNames + 1 {
		answered(cs, string(rune('a'+i))+".many.test", ordinary, 60)
	}
	if !answered(cs, "i.many.test", page, 60).Withhold {
		t.Fatal("the names past the eighth were dropped")
	}
}

// Mutations: no end time under a note; an end time for the same dial host; a connection of another
// account ended or given an end time.
func TestEndsAndEndTimes(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	plain := open(t, cs, 1, "open.site.test", ordinary)
	sameDial := open(t, cs, 2, "images.site.test", strict)
	shared := open(t, cs, 3, "shared.site.test", ordinary, func(h *Hit) { h.Holders = append(h.Holders, holder(2, 1)) })
	more := open(t, cs, 4, "more.site.test", ordinary, func(h *Hit) { h.More = true })

	if got := answered(cs, "search.site.test", strict, 60).End; !slices.Equal(got, []uint64{plain.ID}) {
		t.Fatalf("a strict answer ends %v, want only %d (not %d of the same dial host, nor %d and %d that may be another's)",
			got, plain.ID, sameDial.ID, shared.ID, more.ID)
	}
	if got := answered(cs, "other.site.test", ordinary, 60).End; len(got) != 0 {
		t.Fatalf("an ordinary answer ends %v", got)
	}
	if got := answered(cs, "blocked.site.test", page, 60).End; len(got) != 0 {
		t.Fatalf("a page answer ends %v", got)
	}

	// Admitted while the client may still hold the search answer (and its end not yet asked for):
	// an end time, at the note's end. The same dial host, or a connection that may be another's: none.
	later := open(t, cs, 5, "open.site.test", ordinary)
	open(t, cs, 6, "images.site.test", strict)
	open(t, cs, 7, "shared.site.test", ordinary, func(h *Hit) { h.Holders = append(h.Holders, holder(2, 1)) })
	c.advance(119 * time.Second)
	if due := cs.Tick(); len(due) != 0 {
		t.Fatalf("ended early: %v", due)
	}
	c.advance(2 * time.Second)
	if due := cs.Tick(); !slices.Equal(due, []uint64{later.ID}) {
		t.Fatalf("due %v, want %d", due, later.ID)
	}
	if due := cs.Tick(); len(due) != 0 {
		t.Fatalf("asked twice: %v", due)
	}
}

// Mutations: a page or strict note written by a source that is not validated; its answer past the
// note's end; a connection ended for it; a closed connection left in the index; no note of an
// ordinary answer to a source that is not validated (C1-3).
func TestAnUnvalidatedQueryNotesAndEndsNothing(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	plain := open(t, cs, 1, "open.site.test", ordinary)
	forged := func(r *Reuse) { r.Validated = false }
	if r := answered(cs, "search.site.test", strict, 60, forged); !r.Validate || len(r.End) != 0 {
		t.Fatalf("strict with no note: %+v", r)
	}
	if r := answered(cs, "blocked.site.test", page, 60, forged); !r.Withhold {
		t.Fatalf("a page for a forged source, with a connection open: %+v", r)
	}
	cs.Closed([]uint64{plain.ID}, nil)
	if r := answered(cs, "blocked.site.test", page, 60, forged); !r.Validate || r.Withhold {
		t.Fatalf("a page for a forged source, with no note of it: %+v", r)
	}
	if answered(cs, "blocked.site.test", page, 60).Withhold {
		t.Fatal("an unvalidated query left a note, or a closed connection still counts")
	}
	c.advance(time.Hour)
	cs.Tick()

	// An ordinary answer is noted whoever asked: a client of plain DNS without a cookie caches it.
	// The note hides a page and does nothing else.
	if r := answered(cs, "a.site.test", ordinary, 60, forged); r.Validate || r.Withhold || r.Cap != 0 || len(r.End) != 0 {
		t.Fatalf("ordinary: %+v", r)
	}
	if !answered(cs, "blocked.site.test", page, 60).Withhold {
		t.Fatal("the cached answer of an unvalidated query was not noted")
	}
	sibling := open(t, cs, 2, "open.site.test", ordinary)
	c.advance(time.Hour)
	if due := cs.Tick(); len(due) != 0 {
		t.Fatalf("an unvalidated ordinary answer gave connection %d an end time: %v", sibling.ID, due)
	}
	cs.Closed([]uint64{sibling.ID}, nil)

	answered(cs, "search.site.test", strict, 60)
	c.advance(10 * time.Second)
	if r := answered(cs, "search.site.test", strict, 60, forged); r.Validate || r.Cap != 50 {
		t.Fatalf("inside the note: %+v, want a TTL of 50", r)
	}
	c.advance(50 * time.Second)
	if r := answered(cs, "search.site.test", strict, 60, forged); !r.Validate {
		t.Fatalf("with less than a second to give: %+v", r)
	}
}

// Mutations: a connection of port 80 counted; the flag not written into the tag; a tag without
// the flag read as port 80; a rebuilt connection not judged; notes dropped by a rebuild.
func TestPort80CountsForNothingAlsoAfterARebuild(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	clear := open(t, cs, 1, "open.site.test", ordinary, func(h *Hit) { h.Cleartext = true })
	if answered(cs, "blocked.site.test", page, 60).Withhold {
		t.Fatal("a connection of port 80 withheld a page")
	}
	if r := answered(cs, "search.site.test", strict, 60); len(r.End) != 0 {
		t.Fatalf("a connection of port 80 was ended: %v", r.End)
	}
	c.advance(121 * time.Second) // or the page note would refuse the next connection
	cs.Tick()
	tls := open(t, cs, 2, "open.site.test", strict)
	items := func(cn *Conn) []OpenItem {
		return []OpenItem{{ID: cn.ID, Source: srcA, Socks: cn.Socks, Tag: cn.Tag(sock.MaxTag)}}
	}
	for label, tc := range map[string]struct {
		cn       *Conn
		withhold bool
	}{"port 80": {clear, false}, "port 443": {tls, true}} {
		after, _ := newConns(c, nil) // a restarted dns: no notes, the proxy's list
		after.Rebuild(items(tc.cn))
		if got := answered(after, "blocked.site.test", page, 60).Withhold; got != tc.withhold {
			t.Errorf("%s after a rebuild: withheld %v, want %v", label, got, tc.withhold)
		}
	}

	// Notes outlive a rebuild of the connections. A fresh table: a mark would withhold by itself.
	cs, _ = newConns(c, nil)
	answered(cs, "search.site.test", strict, 60)
	cs.Rebuild(nil)
	if !answered(cs, "blocked.site.test", page, 60).Withhold {
		t.Fatal("the rebuild dropped the notes")
	}
}

// admit is open without its fatal refusal: it gives the reason.
func admit(cs *Conns, id uint64, src netip.Addr, name string, out Outcome, mod ...func(*Hit)) string {
	h := hit(wireName(name), src, out, holder(1, 1))
	for _, f := range mod {
		f(&h)
	}
	_, _, why := cs.Admit(id, src, h, []string{"e1"}, "127.0.0.20:20001")
	return why
}

// C1-1: a Default Rule of Redirect passes eight names of one site easily. The ninth may hide a
// page, and it ends nothing and refuses nothing.
//
// Mutations: the end time of rule 3 or the refusal read from the time of the ordinary names that
// did not fit.
func TestANinthOrdinaryNameEndsAndRefusesNothing(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	for i := range noteNames + 3 {
		answered(cs, string(rune('a'+i))+".many.test", ordinary, 60)
	}
	if why := admit(cs, 1, srcA, "a.many.test", ordinary); why != "" {
		t.Fatalf("refused: %s", why)
	}
	c.advance(121 * time.Second)
	if due := cs.Tick(); len(due) != 0 {
		t.Fatalf("ordinary names alone ended a connection: %v", due)
	}
}

// A page or strict note that finds the set full is still read by rule 3: it takes the place of an
// ordinary one, and when there is none its end is kept apart.
//
// Mutations: a note that does not fit dropped; no eviction of an ordinary note together with the
// overflow time not written; the overflow time of pages or of strict names not read.
func TestAPageOrStrictNoteThatDoesNotFitStillCounts(t *testing.T) {
	other := Outcome{Kind: KindRedirect, Location: 1, Dial: string(wireName("safer.site.test"))}
	for label, tc := range map[string]struct {
		fill, last Outcome
		why        string
		ends       bool
	}{
		"a page among ordinary names":   {ordinary, page, "page_held", false},
		"a strict among ordinary names": {ordinary, strict, "", true},
		"a ninth page":                  {page, page, "page_held", false},
		"a ninth strict":                {other, strict, "", true},
	} {
		c := newClock()
		cs, _ := newConns(c, nil)
		for i := range noteNames {
			answered(cs, string(rune('a'+i))+".many.test", tc.fill, 60)
		}
		if answered(cs, "last.many.test", tc.last, 600).Withhold {
			// A page after ordinary names is withheld, which is rule 1: ask it first instead.
			cs, _ = newConns(c, nil)
			answered(cs, "last.many.test", tc.last, 600)
			for i := range noteNames {
				answered(cs, string(rune('a'+i))+".many.test", tc.fill, 60)
			}
		}
		// The first eight have run out; only the last note is left, wherever it was kept.
		c.advance(121 * time.Second)
		conn := ordinary
		if tc.last == strict {
			conn = other // a connection to another safe host, which the strict name must not ride
		}
		if why := admit(cs, 1, srcA, "open.many.test", conn); why != tc.why {
			t.Errorf("%s: admission %q, want %q", label, why, tc.why)
			continue
		}
		c.advance(time.Hour)
		if due := cs.Tick(); (len(due) == 1) != tc.ends {
			t.Errorf("%s: due %v, want an end %v", label, due, tc.ends)
		}
	}
}

// S1-1: while the client may hold our address for a blocked name, no connection of a sibling name
// is opened for it, so there is none that could carry the blocked one.
//
// Mutations: an end time in place of the refusal; rule 6 left out of it; the Endpoint left out of
// the key; the name's own note counted; port 80 refused; the refusal outliving the note.
func TestNoSiblingConnectionUnderAPageNote(t *testing.T) {
	c := newClock()
	cs, counts := newConns(c, nil)
	answered(cs, "blocked.site.test", page, 60)
	if why := admit(cs, 1, srcA, "open.site.test", ordinary); why != "page_held" || counts["page_held"] != 1 {
		t.Fatalf("a sibling under a page note: %q, counted %d", why, counts["page_held"])
	}
	for label, tc := range map[string]struct {
		name string
		mod  func(*Hit)
	}{
		"port 80":          {"open.site.test", func(h *Hit) { h.Cleartext = true }},
		"another account":  {"open.site.test", func(h *Hit) { h.Holders, h.Accounts = append(h.Holders, holder(2, 1)), 2 }},
		"more holders":     {"open.site.test", func(h *Hit) { h.More = true }},
		"another Endpoint": {"open.site.test", func(h *Hit) { h.Holders = []Holder{holder(2, 1)} }},
		"another site":     {"open.site.org", func(*Hit) {}},
		"its own name":     {"blocked.site.test", func(*Hit) {}},
	} {
		if why := admit(cs, 2, srcA, tc.name, ordinary, tc.mod); why != "" {
			t.Errorf("%s: refused: %s", label, why)
		}
		cs.Closed([]uint64{2}, nil)
	}
	c.advance(121 * time.Second)
	if why := admit(cs, 3, srcA, "open.site.test", ordinary); why != "" {
		t.Fatalf("after the note: %s", why)
	}
}

// S2-1: a blocked name of the family that another site loads now and then writes a page note each
// time the redirected site is idle. The site may be refused once, and then no page is noted again.
//
// Mutations: no mark; the mark not read by rule 1; a mark made by the refusal alone or by the
// answer alone (the two cases below).
func TestASiteUnderATrackersPageIsRefusedOnceAtMost(t *testing.T) {
	c := newClock()
	cs, counts := newConns(c, nil)
	refused := 0
	for minute := range 60 {
		answered(cs, "tracker.site.test", page, 60)
		if minute%3 == 0 {
			answered(cs, "open.site.test", ordinary, 60)
			if why := admit(cs, 1, srcA, "open.site.test", ordinary); why != "" {
				refused++
			}
			cs.Closed([]uint64{1}, nil)
		}
		c.advance(time.Minute)
		cs.Tick()
	}
	if refused > 1 || counts["page_held"] != refused {
		t.Fatalf("the site was refused %d times of 20 (page_held %d)", refused, counts["page_held"])
	}
}

// A refusal that the mark has seen does not come back with the next visit, hours or days later,
// or from the client's next address.
//
// Mutations: a mark that lives a Grant's life; a mark kept with the source's notes.
func TestARefusalDoesNotComeBackAtTheNextVisit(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	refused := 0
	for visit, gap := range []time.Duration{0, 5 * time.Hour, 12 * time.Hour, 5 * time.Hour, 6 * 24 * time.Hour, 25 * time.Hour} {
		c.advance(gap)
		cs.Tick()
		src := netip.AddrFrom4([4]byte{198, 51, 100, byte(visit + 1)})
		from := func(r *Reuse) { r.Source = src }
		// The blocked name first, as a page that embeds it loads it, then the site.
		answered(cs, "embedded.site.test", page, 60, from)
		answered(cs, "open.site.test", ordinary, 60, from)
		if admit(cs, 1, src, "open.site.test", ordinary) != "" {
			refused++
		}
		cs.Closed([]uint64{1}, nil)
	}
	if refused != 1 {
		t.Fatalf("the site was refused %d times of 6 visits, want the first alone", refused)
	}
}

// meet lets a page and a redirected name of a site meet for one client, and lets the notes of the
// page run out, so that only the mark is left.
func meet(c *clock, cs *Conns, site string, of func(*Reuse)) {
	answered(cs, "blocked."+site, page, 60, of)
	answered(cs, "open."+site, ordinary, 60, of)
	c.advance(121 * time.Second)
	cs.Tick()
}

// pageGiven asks for the blocked name of a site; a page that is given leaves its note.
func pageGiven(cs *Conns, site string, of func(*Reuse)) bool {
	return !answered(cs, "blocked."+site, page, 60, of).Withhold
}

// by is a query of one client of an Endpoint that is its own account.
func by(endpoint, client byte) func(*Reuse) {
	return func(r *Reuse) { r.Endpoint, r.Account, r.Client = ep(endpoint), ep(endpoint), ep(client) }
}

// S4-1: a school behind one Endpoint, where every client uses a blocked and a redirected name of
// Google's family. Each is refused once at most, however many there are: no client's mark makes
// room for another's.
//
// Mutations: a bound of an Endpoint below the clients a plan allows; a live mark dropped for a new
// one; the bound of a client counted over all clients of the Endpoint.
func TestManyClientsOfOneEndpointAreRefusedOnceEach(t *testing.T) {
	// The wire's most clients of an Endpoint fit both under the Endpoint's bound and in the share
	// one account gets of the node's (a ninth).
	if l := DefaultLimits(); l.MarksPerEndpoint < wire.MaxClientsPerEP || l.MarksNode/9 < wire.MaxClientsPerEP {
		t.Fatalf("marks: %d of an Endpoint, %d of the node, %d clients", l.MarksPerEndpoint, l.MarksNode, wire.MaxClientsPerEP)
	}
	const clients = 200
	c := newClock()
	cs, _ := newConns(c, nil)
	var refused [clients]int
	for range 5 {
		for i := range clients {
			client := [16]byte{byte(i + 1), 1}
			of := func(r *Reuse) { r.Client = client }
			answered(cs, "www.youtube.com", page, 60, of)
			answered(cs, "gemini.google.com", ordinary, 60, of)
			if admit(cs, 1, srcA, "gemini.google.com", ordinary, func(h *Hit) { h.Holders[0].Client = client }) != "" {
				refused[i]++
			}
			cs.Closed([]uint64{1}, nil)
		}
		c.advance(time.Hour)
		cs.Tick()
	}
	for i, n := range refused {
		if n != 1 {
			t.Fatalf("client %d was refused %d times of 5 visits, want the first alone", i, n)
		}
	}
}

// Past a bound the page is withheld and no mark is lost: a full table costs a page, never a second
// refusal of a site that works.
//
// Mutations: no bound of a client or of an Endpoint; one counted over all clients or Endpoints; a
// live mark dropped for a new one.
func TestAFullBoundWithholdsThePageAndDropsNoMark(t *testing.T) {
	c := newClock()
	cs, counts := newConns(c, func(l *Limits) { l.MarksPerClient, l.MarksPerEndpoint = 2, 3 })
	meet(c, cs, "a.test", by(1, 1))
	meet(c, cs, "b.test", by(1, 1))
	if pageGiven(cs, "c.test", by(1, 1)) {
		t.Fatal("a page for a client whose marks are full")
	}
	if counts["marks_full"] != 1 || counts["page_withheld"] != 1 {
		t.Fatalf("counted %v", counts)
	}
	if !pageGiven(cs, "c.test", by(1, 2)) {
		t.Fatal("one client's marks withheld another's page")
	}
	meet(c, cs, "c.test", by(1, 2))
	if pageGiven(cs, "d.test", by(1, 3)) {
		t.Fatal("a page for an Endpoint whose marks are full")
	}
	if !pageGiven(cs, "d.test", by(2, 3)) {
		t.Fatal("one Endpoint's marks withheld another's page")
	}
	c.advance(121 * time.Second)
	cs.Tick()
	for _, m := range []struct {
		site   string
		client byte
	}{{"a.test", 1}, {"b.test", 1}, {"c.test", 2}} {
		if pageGiven(cs, m.site, by(1, m.client)) {
			t.Errorf("the mark of %s for client %d was lost", m.site, m.client)
		}
	}
}

// The node's room for marks is shared as its pools are (5.4): one account cannot take it all.
//
// Mutations: no bound over the node; no share of it for an account; the share counted for each
// Endpoint.
func TestOneAccountCannotTakeTheNodesMarks(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, func(l *Limits) { l.MarksNode = 16 }) // a share of two
	of := func(endpoint, account byte) func(*Reuse) {
		return func(r *Reuse) { r.Endpoint, r.Account = ep(endpoint), ep(account) }
	}
	meet(c, cs, "a.test", of(1, 1))
	meet(c, cs, "b.test", of(1, 1))
	if pageGiven(cs, "c.test", of(1, 1)) || pageGiven(cs, "c.test", of(3, 1)) {
		t.Fatal("an account past its share got a page")
	}
	if !pageGiven(cs, "c.test", of(2, 2)) {
		t.Fatal("one account's marks withheld another's page")
	}
}

// A page that was given while there was room is marked even when the room has gone since: the mark
// is what keeps rule 3 from refusing the site again.
//
// Mutation: the bound asked again where the mark is made.
func TestAPageAlreadyGivenIsMarkedPastTheBound(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, func(l *Limits) { l.MarksPerClient = 1 })
	if !pageGiven(cs, "a.test", by(1, 1)) || !pageGiven(cs, "b.test", by(1, 1)) {
		t.Fatal("no page with no mark yet")
	}
	answered(cs, "open.a.test", ordinary, 60, by(1, 1))
	answered(cs, "open.b.test", ordinary, 60, by(1, 1))
	// Asked of the marks themselves: with the client's bound full a page is withheld whether
	// the second mark was made or not.
	if n := len(cs.marks.due); n != 2 {
		t.Fatalf("%d marks for two pages given", n)
	}
	c.advance(121 * time.Second)
	cs.Tick()
	if pageGiven(cs, "a.test", by(1, 1)) || pageGiven(cs, "b.test", by(1, 1)) {
		t.Fatal("a page that was given left no mark")
	}
}

// S4-3: what has ended takes no memory and no room, and a renewed mark ends when its renewal says.
//
// Mutations: ended marks kept until their room is wanted; the queue not reordered by a renewal; an
// emptied Endpoint's set kept; the account's count not given back.
func TestEndedMarksAreDropped(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	meet(c, cs, "a.test", by(1, 1))
	c.advance(time.Hour)
	meet(c, cs, "b.test", by(2, 1))
	c.advance(time.Hour)
	answered(cs, "open.a.test", ordinary, 60, by(1, 1)) // a.test now ends after b.test
	c.advance(markLife - 30*time.Minute)
	cs.Tick()
	if len(cs.marks.byEp) != 1 || cs.marks.byEp[ep(1)] == nil || len(cs.marks.due) != 1 || cs.marks.pool.total != 1 {
		t.Fatalf("after the first end: %d Endpoints, %d queued, %d counted", len(cs.marks.byEp), len(cs.marks.due), cs.marks.pool.total)
	}
	c.advance(time.Hour)
	cs.Tick()
	if len(cs.marks.byEp) != 0 || len(cs.marks.due) != 0 || cs.marks.pool.total != 0 || len(cs.marks.pool.by) != 0 {
		t.Fatalf("after the last end: %d Endpoints, %d queued, %d counted", len(cs.marks.byEp), len(cs.marks.due), cs.marks.pool.total)
	}
}

// The marks of an Endpoint that has gone are dropped with all they hold, and another's stay.
//
// Mutations: the marks left in the queue or in the account's count; every Endpoint's dropped.
func TestTheMarksOfAGoneEndpointAreForgotten(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	for _, site := range []string{"a.test", "b.test", "c.test"} {
		meet(c, cs, site, by(1, 1))
	}
	meet(c, cs, "a.test", by(2, 1))
	cs.ForgetMarks(func(e [16]byte) bool { return e == ep(2) })
	if len(cs.marks.byEp) != 1 || len(cs.marks.due) != 1 || cs.marks.pool.total != 1 {
		t.Fatalf("%d Endpoints, %d queued, %d counted", len(cs.marks.byEp), len(cs.marks.due), cs.marks.pool.total)
	}
	if !pageGiven(cs, "a.test", by(1, 1)) || pageGiven(cs, "a.test", by(2, 1)) {
		t.Fatal("the wrong Endpoint was forgotten")
	}
}

// The node has one lock and every tenant's answers and verdicts wait for it, so the marks of a large
// Endpoint are dropped a batch at a time with the lock free in between.
//
// Mutations: an Endpoint's marks dropped in one hold, or all batches under one; what is past the
// first batch left.
func TestForgettingALargeEndpointFreesTheLockBetweenBatches(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	const total = 2*forgetBatch + 1
	for i := range total {
		k := shareKey{ep: ep(1), client: [16]byte{byte(i), byte(i >> 8), 1}, family: "a.test"}
		cs.marks.set(k, ep(1), c.now().Add(markLife))
	}
	var left []int
	cs.ForgetMarks(func([16]byte) bool {
		if !cs.mu.TryLock() {
			t.Fatal("asked under the lock")
		}
		defer cs.mu.Unlock()
		left = append(left, cs.marks.pool.total)
		return false
	})
	if want := []int{total, total - forgetBatch, 1}; !slices.Equal(left, want) {
		t.Fatalf("marks left before each batch %v, want %v", left, want)
	}
	if len(cs.marks.byEp) != 0 || len(cs.marks.due) != 0 || cs.marks.pool.total != 0 {
		t.Fatalf("%d Endpoints, %d queued, %d counted", len(cs.marks.byEp), len(cs.marks.due), cs.marks.pool.total)
	}
}

// A mark that a refused connection made counts in the share of its holder's account, as one that an
// answer made does.
//
// Mutations: the refusal marking under no account, or under the Endpoint.
func TestARefusedConnectionsMarkCountsInItsHoldersAccount(t *testing.T) {
	c := newClock()
	cs, counts := newConns(c, func(l *Limits) { l.MarksNode = 8 }) // a share of one
	of := func(account byte) func(*Reuse) { return func(r *Reuse) { r.Account = ep(account) } }
	if !pageGiven(cs, "a.test", of(9)) {
		t.Fatal("no page with no mark yet")
	}
	if why := admit(cs, 1, srcA, "open.a.test", ordinary, func(h *Hit) { h.Holders[0].Account = ep(9) }); why != "page_held" {
		t.Fatalf("admit under a page note: %q", why)
	}
	if pageGiven(cs, "b.test", of(9)) || counts["marks_full"] != 1 {
		t.Fatalf("a page for the account whose share the mark fills: %v", counts)
	}
	if !pageGiven(cs, "c.test", of(8)) {
		t.Fatal("the mark of one account withheld another's page")
	}
}

// Mutations: no mark by a redirected answer; none by a refused connection; a mark that never ends
// or is not renewed; a mark made by a source that is not validated; a mark seen by another
// Endpoint, client or site; a source in the mark's key.
func TestWhereAPageAndARedirectHaveMetNoPageIsNotedForDays(t *testing.T) {
	past := func(c *clock, cs *Conns, d time.Duration) { c.advance(d); cs.Tick() }
	withheld := func(cs *Conns, mod ...func(*Reuse)) bool {
		return answered(cs, "blocked.site.test", page, 60, mod...).Withhold
	}

	// By the answer alone: no connection was tried.
	c := newClock()
	cs, _ := newConns(c, nil)
	withheld(cs)
	answered(cs, "open.site.test", ordinary, 60)
	past(c, cs, 121*time.Second)
	if !withheld(cs) {
		t.Fatal("an answer beside a page note left no mark")
	}
	if withheld(cs, func(r *Reuse) { r.Endpoint = ep(2) }) {
		t.Fatal("another Endpoint saw the mark")
	}
	if answered(cs, "blocked.site.org", page, 60).Withhold {
		t.Fatal("another site saw the mark")
	}
	if withheld(cs, func(r *Reuse) { r.Client = ep(7) }) {
		t.Fatal("another client saw the mark")
	}
	if !withheld(cs, func(r *Reuse) { r.Source = netip.MustParseAddr("198.51.100.7") }) {
		t.Fatal("the mark did not follow the client to its next address")
	}
	// Renewed by a redirected answer, and it ends after that.
	past(c, cs, markLife-3*time.Minute)
	answered(cs, "open.site.test", ordinary, 60)
	past(c, cs, markLife-time.Second)
	if !withheld(cs) {
		t.Fatal("the mark was not renewed")
	}
	past(c, cs, 2*time.Second)
	if withheld(cs) {
		t.Fatal("the mark did not end")
	}

	// By the refused connection alone: the client kept an older answer of the site.
	cs, _ = newConns(c, nil)
	withheld(cs)
	if why := admit(cs, 1, srcA, "open.site.test", ordinary); why != "page_held" {
		t.Fatalf("admission %q", why)
	}
	past(c, cs, 121*time.Second)
	if !withheld(cs) {
		t.Fatal("a refused connection left no mark")
	}

	// A forged source makes none: its note runs out like any other.
	cs, _ = newConns(c, nil)
	withheld(cs)
	answered(cs, "open.site.test", ordinary, 60, func(r *Reuse) { r.Validated = false })
	past(c, cs, 121*time.Second)
	if withheld(cs) {
		t.Fatal("a source that is not validated made a mark")
	}
}

// C2-1: other sites load blocked names of Google and Meta (a tracker, a font), and a page note of
// one would refuse google.com. A page is given there only for a name the customer named, and where
// the policy gives none no note is left.
//
// Mutations: a family left out of PageKept; NoPage not read; a note written for a page that is
// not given.
func TestAPageThePolicyDoesNotGiveLeavesNoNote(t *testing.T) {
	c := newClock()
	cs, counts := newConns(c, nil)
	noPage := func(r *Reuse) { r.NoPage = true }
	for _, name := range []string{"www.google-analytics.com", "connect.facebook.net"} {
		if PageKept(wireName(name), false) || !answered(cs, name, page, 60, noPage).Withhold {
			t.Fatalf("%s: a page for a name the customer did not name", name)
		}
	}
	if counts["page_withheld"] != 2 {
		t.Fatalf("page_withheld %d", counts["page_withheld"])
	}
	for i, name := range []string{"www.google.com", "www.facebook.com"} {
		if why := admit(cs, uint64(i+1), srcA, name, ordinary); why != "" {
			t.Fatalf("%s: refused: %s", name, why)
		}
	}
	// The customer's own block of a site keeps its page, and rule 3 with it.
	cs, _ = newConns(c, nil)
	if answered(cs, "www.youtube.com", page, 60).Withhold || !PageKept(wireName("www.youtube.com"), true) {
		t.Fatal("a named block gave no page")
	}
	if why := admit(cs, 1, srcA, "www.google.com", ordinary); why != "page_held" {
		t.Fatalf("a sibling of a named page: %q", why)
	}
	if answered(cs, "tracker.site.test", page, 60).Withhold || !PageKept(wireName("tracker.site.test"), false) {
		t.Fatal("a listed block of another site gave no page")
	}
}

// S2-2: devices behind one address share a note. A later answer of the same decision with a shorter
// TTL (the Block TTL lowered, a location down) does not cut what an older answer is still held for.
//
// Mutations: the newer end taken; the older note of another decision (kind or dial host) kept.
func TestAShorterAnswerDoesNotCutTheNoteOfAnOlderOne(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	answered(cs, "blocked.site.test", page, 60)
	c.advance(time.Second)
	answered(cs, "blocked.site.test", page, 5)
	c.advance(70 * time.Second)
	if why := admit(cs, 1, srcA, "open.site.test", ordinary); why != "page_held" {
		t.Fatalf("a sibling 71 s after the 60 s answer: %q", why)
	}

	// Another decision replaces it: the name is not blocked any more.
	cs, _ = newConns(c, nil)
	answered(cs, "blocked.site.test", page, 60)
	answered(cs, "blocked.site.test", ordinary, 5)
	if why := admit(cs, 1, srcA, "open.site.test", ordinary); why != "" {
		t.Fatalf("after the name's redirect: %q", why)
	}
	// Nor does the redirect inherit the longer end of the page it replaced: its own note, 65 s,
	// is over, so a blocked sibling gets its page again.
	cs, _ = newConns(c, nil)
	answered(cs, "blocked.site.test", page, 60)
	answered(cs, "blocked.site.test", ordinary, 5)
	c.advance(70 * time.Second)
	cs.Tick()
	if !pageGiven(cs, "other.site.test", func(*Reuse) {}) {
		t.Fatal("the redirect's note lived as long as the page's")
	}
	// And a strict name that now dials another host does not keep the older host's end.
	cs, _ = newConns(c, nil)
	answered(cs, "search.site.test", strict, 60)
	other := Outcome{Kind: KindRedirect, Location: 1, Dial: string(wireName("safer.site.test"))}
	answered(cs, "search.site.test", other, 5)
	open(t, cs, 1, "images.site.test", other)
	c.advance(time.Hour)
	if due := cs.Tick(); len(due) != 0 {
		t.Fatalf("a connection to the host now dialled was ended: %v", due)
	}
}

// C2-2: the GeoIP lookup runs under the node-wide lock, so only the width that compares ASNs pays
// it.
//
// Mutation: the lookup made whenever a function is set.
func TestTheASNIsAskedUnderTheCarrierWidthAlone(t *testing.T) {
	asked := 0
	asn := func(netip.Addr) uint32 { asked++; return 100 }
	for _, tc := range []struct {
		width Width
		want  bool
	}{{WidthExact, false}, {WidthPrefix24, false}, {WidthCarrier, true}} {
		asked = 0
		cs, _ := newConns(newClock(), nil)
		cs.SetWidth(tc.width, asn)
		answered(cs, "open.site.test", ordinary, 60)
		admit(cs, 1, srcA, "open.site.test", ordinary)
		if (asked > 0) != tc.want {
			t.Errorf("width %d: asked %d times", tc.width, asked)
		}
	}
}

// S1-2, C1-2: Safe Search and Restricted YouTube dial two names of one family. The strict ones are
// one address and neither ends the other; the moderate one asks for less, so only a strict name
// ends a moderate connection, and never the other way.
//
// Mutations: the dial hosts compared as strings; the relation made symmetric; a constant with a
// wrong label length.
func TestTheStrictHostsOfGoogleDoNotEndEachOther(t *testing.T) {
	for _, d := range []string{dialSafeSearch, dialRestrict, dialRestrictModerate} {
		n, err := names.FromCanonicalWire([]byte(d))
		if err != nil || !wire.IsRewriteTarget(n) {
			t.Fatalf("%q is no rewrite target: %v", d, err)
		}
	}
	strictly := func(host string) Outcome {
		return Outcome{Kind: KindRedirect, Location: 1, Dial: string(wireName(host))}
	}
	search, tube, moderate := strictly("forcesafesearch.google.com"), strictly("restrict.youtube.com"), strictly("restrictmoderate.youtube.com")

	c := newClock()
	cs, _ := newConns(c, nil)
	answered(cs, "www.google.com", search, 60)
	g := open(t, cs, 1, "www.google.com", search)
	answered(cs, "www.youtube.com", tube, 60)
	y := open(t, cs, 2, "www.youtube.com", tube)
	for _, q := range []struct {
		name string
		out  Outcome
	}{{"www.google.com", search}, {"www.youtube.com", tube}, {"www.google.com", search}} {
		if end := answered(cs, q.name, q.out, 60).End; len(end) != 0 {
			t.Fatalf("%s ended %v of %d and %d", q.name, end, g.ID, y.ID)
		}
	}
	c.advance(time.Hour)
	if due := cs.Tick(); len(due) != 0 {
		t.Fatalf("strict hosts gave each other end times: %v", due)
	}
	cs.Rebuild(nil)

	answered(cs, "www.google.com", search, 60)
	g = open(t, cs, 3, "www.google.com", search)
	if end := answered(cs, "m.youtube.com", moderate, 60).End; len(end) != 0 {
		t.Fatalf("a moderate name ended a strict connection: %v", end)
	}
	cs.Closed([]uint64{g.ID}, nil)
	m := open(t, cs, 4, "m.youtube.com", moderate) // under the search note: the moderate host does not cover it
	if end := answered(cs, "www.google.com", search, 60).End; !slices.Equal(end, []uint64{m.ID}) {
		t.Fatalf("a search name ends %v, want the moderate connection %d", end, m.ID)
	}
	c.advance(121 * time.Second)
	if due := cs.Tick(); !slices.Equal(due, []uint64{m.ID}) {
		t.Fatalf("due %v, want %d", due, m.ID)
	}
}

// S1-3: with a wider grant_width the sources are compared as Table.Probe matches them, so another
// network with the customer's resolver ID ends no connection and hides no page.
//
// Mutations: every source compared under a wide width; the /24 or the ASN not compared; an unknown
// ASN taken as equal; the ASN of a note or of a connection not kept.
func TestSourcesAreComparedAsTheWidthMatchesThem(t *testing.T) {
	asns := map[netip.Addr]uint32{}
	at := func(s string, asn uint32) netip.Addr {
		a := netip.MustParseAddr(s)
		asns[a] = asn
		return a
	}
	home := at("192.0.2.10", 100)
	mate := at("192.0.2.11", 200)       // the same /24
	carrier := at("203.0.113.77", 100)  // the same ASN
	stranger := at("198.51.100.9", 300) // neither
	unknown := at("198.51.100.10", 0)
	unknown2 := at("198.51.101.10", 0)
	v6 := at("2001:db8::1", 400)
	v6b := at("2001:db8::2", 400)
	for _, tc := range []struct {
		width     Width
		open, ask netip.Addr
		near      bool
	}{
		{WidthExact, home, home, true}, {WidthExact, home, mate, false}, {WidthExact, home, carrier, false},
		{WidthPrefix24, home, mate, true}, {WidthPrefix24, home, carrier, false}, {WidthPrefix24, home, stranger, false},
		{WidthPrefix24, v6, v6b, false},
		{WidthCarrier, home, carrier, true}, {WidthCarrier, home, mate, false}, {WidthCarrier, home, stranger, false},
		{WidthCarrier, unknown, unknown2, false},
	} {
		from := func(r *Reuse) { r.Source = tc.ask }
		// An open connection: it withholds a page and a strict name ends it.
		cs, _ := newConns(newClock(), nil)
		cs.SetWidth(tc.width, func(a netip.Addr) uint32 { return asns[a] })
		if why := admit(cs, 1, tc.open, "open.site.test", ordinary); why != "" {
			t.Fatal(why)
		}
		if got := answered(cs, "blocked.site.test", page, 60, from).Withhold; got != tc.near {
			t.Errorf("width %d, open %s, asked from %s: withheld %v", tc.width, tc.open, tc.ask, got)
		}
		if got := len(answered(cs, "search.site.test", strict, 60, from).End) == 1; got != tc.near {
			t.Errorf("width %d, open %s, asked from %s: ended %v", tc.width, tc.open, tc.ask, got)
		}
		// A cached answer and a page note of the other source.
		cs, _ = newConns(newClock(), nil)
		cs.SetWidth(tc.width, func(a netip.Addr) uint32 { return asns[a] })
		answered(cs, "open.site.test", ordinary, 60, func(r *Reuse) { r.Source = tc.open })
		if got := answered(cs, "blocked.site.test", page, 60, from).Withhold; got != tc.near {
			t.Errorf("width %d, cached at %s, asked from %s: withheld %v", tc.width, tc.open, tc.ask, got)
		}
		cs, _ = newConns(newClock(), nil)
		cs.SetWidth(tc.width, func(a netip.Addr) uint32 { return asns[a] })
		answered(cs, "blocked.site.test", page, 60, from)
		if got := admit(cs, 2, tc.open, "open.site.test", ordinary) == "page_held"; got != tc.near {
			t.Errorf("width %d, page asked from %s, connection of %s: refused %v", tc.width, tc.ask, tc.open, got)
		}
	}
}

// The tag is what a restart of dns rebuilds a connection from, and it holds two marks that were
// built apart: a down page (6.5, value 8) and a connection of port 80 (5.7, value 16). Each comes
// back alone and as itself. Mutant: one value for both.
func TestTheTagKeepsADownPageAndPort80Apart(t *testing.T) {
	for _, c := range []struct{ down, cleartext bool }{{false, false}, {true, false}, {false, true}} {
		cn := &Conn{Out: Outcome{Kind: KindRedirect, Location: 5}, Name: string(nameX), EntrySrc: srcA, Down: c.down, Cleartext: c.cleartext}
		if c.down {
			cn.Out = Outcome{Kind: KindBlockPage}
		}
		got := decodeTag(cn.Tag(1024))
		if got == nil || got.Down != c.down || got.Cleartext != c.cleartext {
			t.Errorf("down %v port 80 %v: read back as %+v", c.down, c.cleartext, got)
		}
	}
}
