package dnsrole

import (
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/catalog"
	"github.com/Kup1ng/CtrlZ-Node/internal/catalog/catalogtest"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
)

type catEnv struct {
	e     *Env
	root  string
	mu    sync.Mutex
	acks  []*sock.CatalogAck
	retir []io.Closer
	apps  []string
}

func newCatEnv(t *testing.T) *catEnv {
	t.Helper()
	c := &catEnv{e: newEnv(), root: t.TempDir()}
	c.e.SetStoreRoot(c.root)
	c.e.cs.reply = func(m *sock.Msg) { c.mu.Lock(); c.acks = append(c.acks, m.CatalogAck); c.mu.Unlock() }
	c.e.cs.retire = func(d time.Duration, cl io.Closer) {
		if d != catalog.CloseDelay {
			t.Errorf("a replaced set is closed after %v, want %v", d, catalog.CloseDelay)
		}
		c.retir = append(c.retir, cl)
	}
	c.e.OnApply(func(typ string) { c.apps = append(c.apps, typ) })
	t.Cleanup(func() {
		_ = c.e.Catalog().Close()
		for _, cl := range c.retir {
			_ = cl.Close()
		}
	})
	return c
}

func (c *catEnv) dir() string { return filepath.Join(c.root, "catalog") }

func (c *catEnv) msg(t *testing.T, ref *policyv1.CatalogRef) *sock.Msg {
	t.Helper()
	b, err := proto.Marshal(ref)
	if err != nil {
		t.Fatal(err)
	}
	return &sock.Msg{Type: sock.TypeCatalog, Catalog: &sock.Catalog{Ref: b, Paths: catalog.Paths(c.dir(), ref)}}
}

func (c *catEnv) apply(m *sock.Msg) { c.e.apply(m, "", nil, nil) }

func (c *catEnv) lastAck(t *testing.T) *sock.CatalogAck {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.acks) == 0 {
		t.Fatal("no ack was sent")
	}
	return c.acks[len(c.acks)-1]
}

func nm(s string) names.Name { return names.MustString(s) }

// A catalog message opens the set, swaps one pointer, tells the query path and answers with the
// version; the set before it is closed 60 s later and not at once.
func TestCatalogMessageSwapsTheSetAndAcks(t *testing.T) {
	c := newCatEnv(t)
	if c.e.CatalogSet() != nil || c.e.Catalog() != nil {
		t.Fatal("a set before any message")
	}
	if !c.e.CatalogSet().NeverProxied(nm("example.com")) {
		t.Fatal("with no set a Redirect must be Bypass: NeverProxied answers true")
	}
	w1, w2 := catalogtest.New(t, 1, 1), catalogtest.New(t, 2, 2)
	w1.Install(t, c.dir())
	w2.Install(t, c.dir())

	c.apply(c.msg(t, w1.Ref))
	if a := c.lastAck(t); a.Version != 1 || a.Err != "" {
		t.Fatalf("ack %+v", a)
	}
	s1 := c.e.Catalog()
	if s1 == nil || c.e.CatalogSet() != s1.Policy || s1.Version() != 1 {
		t.Fatal("the set was not taken")
	}
	if c.e.CatalogSet().NeverProxied(nm("example.com")) || !c.e.CatalogSet().NeverProxied(nm("www.bank.example")) {
		t.Fatal("the set does not judge D42")
	}
	if len(c.apps) != 1 || c.apps[0] != sock.TypeCatalog {
		t.Fatalf("the query path was told %v", c.apps)
	}
	if len(c.retir) != 0 {
		t.Fatal("something was retired by the first set")
	}

	c.apply(c.msg(t, w2.Ref))
	if a := c.lastAck(t); a.Version != 2 || a.Err != "" || c.e.Catalog().Version() != 2 {
		t.Fatalf("ack %+v", a)
	}
	if len(c.retir) != 1 {
		t.Fatalf("%d sets retired, want the first one", len(c.retir))
	}
	// The set a query loaded before the swap still answers until it is closed.
	if !s1.Policy.NeverProxied(nm("bank.example")) {
		t.Fatal("the replaced set stopped answering at the swap")
	}
}

// What dns does not take, it refuses with a code and leaves the set in use.
func TestCatalogMessageRefusals(t *testing.T) {
	c := newCatEnv(t)
	w1, w2 := catalogtest.New(t, 1, 1), catalogtest.New(t, 2, 2)
	w1.Install(t, c.dir())
	c.apply(c.msg(t, w1.Ref))

	cases := map[string]struct {
		m    func() *sock.Msg
		code string
	}{
		"files missing": {func() *sock.Msg { return c.msg(t, w2.Ref) }, catalog.CodeMissing},
		"a path elsewhere": {func() *sock.Msg {
			m := c.msg(t, w1.Ref)
			m.Catalog.Paths[0] = filepath.Join(c.root, "keys", "node.key")
			return m
		}, catalog.CodePath},
		"fewer paths than tables": {func() *sock.Msg {
			m := c.msg(t, w1.Ref)
			m.Catalog.Paths = m.Catalog.Paths[:1]
			return m
		}, catalog.CodePath},
		"junk for a reference": {func() *sock.Msg {
			return &sock.Msg{Type: sock.TypeCatalog, Catalog: &sock.Catalog{Ref: []byte{0xff, 0xff, 0xff}}}
		}, catalog.CodeReference},
		"a zero key": {func() *sock.Msg {
			r := proto.Clone(w1.Ref).(*policyv1.CatalogRef)
			r.Key = make([]byte, 16)
			return c.msg(t, r)
		}, catalog.CodeReference},
	}
	for name, tc := range cases {
		before := c.e.Catalog()
		c.apply(tc.m())
		if a := c.lastAck(t); a.Err != tc.code {
			t.Errorf("%s: ack %+v, want %q", name, a, tc.code)
		}
		if c.e.Catalog() != before {
			t.Errorf("%s: the set in use changed", name)
		}
	}
	// A message sent before the role knows its root is refused whole.
	e := newEnv()
	var got *sock.CatalogAck
	e.cs.reply = func(m *sock.Msg) { got = m.CatalogAck }
	e.apply(c.msg(t, w1.Ref), "", nil, nil)
	if got == nil || got.Err != catalog.CodePath || e.Catalog() != nil {
		t.Fatalf("a Env with no root took a set: %+v", got)
	}
}

// A resend of the set in use (a reconnect) is acknowledged and swaps nothing.
func TestCatalogResendIsAckedAndSwapsNothing(t *testing.T) {
	c := newCatEnv(t)
	w := catalogtest.New(t, 1, 1)
	w.Install(t, c.dir())
	c.apply(c.msg(t, w.Ref))
	s := c.e.Catalog()
	c.apply(c.msg(t, w.Ref))
	if a := c.lastAck(t); a.Version != 1 || a.Err != "" || c.e.Catalog() != s || len(c.retir) != 0 || len(c.apps) != 1 {
		t.Fatalf("ack %+v retired %d apps %v", a, len(c.retir), c.apps)
	}
}

// The GeoIP pair is taken only from bundles/geoip/ of the store, and a bad pair leaves the old one.
func TestGeoIPMessageIsHeldToTheBundleDirectory(t *testing.T) {
	c := newCatEnv(t)
	dir := filepath.Join(c.root, "bundles", "geoip", "7")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	junk := filepath.Join(dir, "country.mmdb")
	if err := os.WriteFile(junk, []byte("not a database"), 0o640); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(c.root, "country.mmdb")
	os.WriteFile(outside, []byte("x"), 0o640)
	for name, g := range map[string]*sock.GeoIP{
		"junk under the directory": {Country: junk, ASN: junk},
		"outside the directory":    {Country: outside, ASN: outside},
		"the directory itself":     {Country: filepath.Join(c.root, "bundles", "geoip"), ASN: junk},
		"a path with ..":           {Country: filepath.Join(dir, "..", "..", "..", "country.mmdb"), ASN: junk},
	} {
		if c.e.setGeoIP(g) {
			t.Errorf("%s: a pair was taken", name)
		}
	}
	// With no pair every country is unknown, and the Env's Geo is never nil.
	if c.e.Geo() == nil || c.e.Geo().Country(netip.MustParseAddr("91.99.1.1")) != [2]byte{} {
		t.Fatal("an unknown address was not unknown")
	}
	// A GeoIP message goes to the query path like the others.
	c.apply(&sock.Msg{Type: sock.TypeGeoIP, GeoIP: &sock.GeoIP{Country: junk, ASN: junk}})
	if len(c.apps) != 1 || c.apps[0] != sock.TypeGeoIP {
		t.Fatalf("the query path was told %v", c.apps)
	}
}

func sealRef(t *testing.T, dir, name string, ref *policyv1.CatalogRef) {
	t.Helper()
	b, err := proto.Marshal(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), fsx.Seal("CZCR", b), 0o640); err != nil {
		t.Fatal(err)
	}
}

// G-NG1-5: a dns that restarts alone opens the stored set at once, and the agent's later message
// for the same reference is a resend.
func TestOpenStoredSetAtStart(t *testing.T) {
	c := newCatEnv(t)
	w1, w2 := catalogtest.New(t, 1, 1), catalogtest.New(t, 2, 2)
	w1.Install(t, c.dir())
	w2.Install(t, c.dir())
	c.e.openStored()
	if c.e.Catalog() != nil {
		t.Fatal("no reference on disk, so no set")
	}
	sealRef(t, c.dir(), "use.ref", w2.Ref)
	sealRef(t, c.dir(), "prev.ref", w1.Ref)
	c.e.openStored()
	if s := c.e.Catalog(); s == nil || s.Version() != 2 || c.e.CatalogSet().NeverProxied(nm("example.com")) {
		t.Fatal("the set in use must be open before the first query")
	}
	c.apply(c.msg(t, w2.Ref))
	if a := c.lastAck(t); a.Version != 2 || a.Err != "" || len(c.retir) != 0 {
		t.Fatalf("the agent's message is a resend: %+v", a)
	}
}

// A set in use that does not open falls back to the one before it.
func TestOpenStoredSetFallsBack(t *testing.T) {
	c := newCatEnv(t)
	w1, w2 := catalogtest.New(t, 1, 1), catalogtest.New(t, 2, 2)
	w1.Install(t, c.dir()) // the files of the newer set are not on disk
	sealRef(t, c.dir(), "use.ref", w2.Ref)
	sealRef(t, c.dir(), "prev.ref", w1.Ref)
	c.e.openStored()
	if s := c.e.Catalog(); s == nil || s.Version() != 1 {
		t.Fatal("the previous set must serve when the one in use does not open")
	}
}
