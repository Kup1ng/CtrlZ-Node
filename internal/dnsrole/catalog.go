package dnsrole

import (
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/catalog"
	"github.com/Kup1ng/CtrlZ-Node/internal/geo"
)

// The catalogue set and the GeoIP pair of the node (p6-catalog 11.3, 10.1). The agent judges and
// names them; dns opens them, swaps one pointer and, for the set, answers catalog_ack. A set or a
// pair that does not open leaves the one in use: a node that stops answering over a bad file is
// worse than one that does not use it.
//
// What these pointers are read by. A query loads the set pointer once, in the query path
// (internal/dns), and nothing keeps it past the query: the old set stays mapped for
// catalog.CloseDelay after a swap, longer than any query or Domain Test.

// catState is what the Env keeps for the swaps of the two. The zero value is a node with neither:
// every Redirect is Bypass (the set's NeverProxied answers true with no set), and country and
// network are unknown.
type catState struct {
	mu sync.Mutex // serialises the swaps; the readers use the atomics
	// catDir and geoDir are the only places a message's paths may name: the agent's catalog/
	// and bundles/geoip/ under the store root. Empty until the role configures them, which makes
	// every message refused.
	catDir, geoDir string
	// reply sends a message to the agent (the ack). Nil in a test that does not read one.
	reply func(*sock.Msg)
	// retire closes c after d; a test replaces it.
	retire func(d time.Duration, c io.Closer)
}

// SetStoreRoot tells the Env where the agent keeps the files a message may name (the store root,
// /var/lib/ctrlz). The role calls it once, before the socket connects.
func (e *Env) SetStoreRoot(root string) {
	e.cs.mu.Lock()
	defer e.cs.mu.Unlock()
	e.cs.catDir = filepath.Join(root, "catalog")
	e.cs.geoDir = filepath.Join(root, "bundles", "geoip")
}

// Catalog is the set in use, nil before the first one. The Set is never changed, only replaced.
func (e *Env) Catalog() *catalog.Set { return e.cat.Load() }

// CatalogSet is the shared evaluator's view of the set in use: one pointer load, nil when there
// is none. policy.CatalogSet's methods accept nil (NeverProxied answers true), which is why the
// query path may hand it on as it is.
func (e *Env) CatalogSet() *policy.CatalogSet {
	if s := e.cat.Load(); s != nil {
		return s.Policy
	}
	return nil
}

// Geo is the node's GeoIP pair as the evaluator reads it. It is never nil: with no file it
// answers "unknown" for every address.
func (e *Env) Geo() *geo.Geo { return e.geo }

func (e *Env) retireLater(c io.Closer) {
	if e.cs.retire != nil {
		e.cs.retire(catalog.CloseDelay, c)
		return
	}
	time.AfterFunc(catalog.CloseDelay, func() {
		defer func() { _ = recover() }()
		_ = c.Close()
	})
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// setCatalog opens the set the agent named and, when it opens, swaps it in. The answer is the ack
// to send: the version, and the code of the refusal when there is one. Nothing here panics.
func (e *Env) setCatalog(c *sock.Catalog) (ack *sock.CatalogAck, swapped bool) {
	e.cs.mu.Lock()
	defer e.cs.mu.Unlock()
	ref := &policyv1.CatalogRef{}
	if proto.Unmarshal(c.Ref, ref) != nil || wire.ValidateCatalog(ref) != nil {
		return &sock.CatalogAck{Version: ref.GetCatalogVersion(), Err: catalog.CodeReference}, false
	}
	fail := func(code string) (*sock.CatalogAck, bool) {
		return &sock.CatalogAck{Version: ref.CatalogVersion, Err: code}, false
	}
	// The paths are the agent's word for where the files are, and a hostile or broken sender could
	// name any file of the host. dns opens only what is in the agent's directory under the name
	// of its hash, so a path that is anything else opens nothing.
	if e.cs.catDir == "" || len(c.Paths) != len(ref.Tables) {
		return fail(catalog.CodePath)
	}
	for i, t := range ref.Tables {
		if c.Paths[i] != catalog.PathOf(e.cs.catDir, [32]byte(t.Hash)) {
			return fail(catalog.CodePath)
		}
	}
	if cur := e.cat.Load(); cur != nil && proto.Equal(cur.Ref, ref) {
		return &sock.CatalogAck{Version: ref.CatalogVersion}, false // a resend of the set in use
	}
	set, err := catalog.Open(e.cs.catDir, ref, catalog.OpenOptions{})
	if err != nil {
		var ce *catalog.Error
		if errors.As(err, &ce) {
			return fail(ce.Code)
		}
		return fail(catalog.CodeOpen)
	}
	if old := e.cat.Swap(set); old != nil {
		e.retireLater(closerFunc(old.Close))
	}
	return &sock.CatalogAck{Version: ref.CatalogVersion}, true
}

// setGeoIP opens the pair the agent named. Both paths must be under bundles/geoip/ of the store;
// anything else, and a pair that does not open, leaves the pair in use (internal/geo).
func (e *Env) setGeoIP(g *sock.GeoIP) bool {
	e.cs.mu.Lock()
	dir := e.cs.geoDir
	e.cs.mu.Unlock()
	if dir == "" || !under(dir, g.Country) || !under(dir, g.ASN) {
		return false
	}
	return e.geo.Open(g.Country, g.ASN) == nil
}

// under reports whether p is a clean path strictly below dir.
func under(dir, p string) bool {
	return filepath.Clean(p) == p && strings.HasPrefix(p, dir+string(filepath.Separator)) && len(p) > len(dir)+1
}

// openStored opens the set the agent was serving before dns started, the one in use and, when that
// does not open, the one before it. Without it a dns that restarts alone (an OOM, an upgrade, a
// reboot with the agent still hashing) answers identified queries from the image on disk with no
// set, so every filter and service matches nothing and Safe Search does not act until the agent's
// socket delivers the set; a blocked name would get its real answer, and the device would cache it.
// The agent's later `catalog` message names the same reference and is acknowledged as a resend. A
// reference that is missing, unreadable or does not open leaves no set, as before.
func (e *Env) openStored() {
	e.cs.mu.Lock()
	defer e.cs.mu.Unlock()
	if e.cs.catDir == "" || e.cat.Load() != nil {
		return
	}
	use, prev := catalog.LoadStored(e.cs.catDir)
	for _, ref := range []*policyv1.CatalogRef{use, prev} {
		if ref == nil {
			continue
		}
		if set, err := catalog.Open(e.cs.catDir, ref, catalog.OpenOptions{}); err == nil {
			e.cat.Store(set)
			return
		}
	}
}

// sendAck answers the agent.
func (e *Env) sendAck(a *sock.CatalogAck) {
	if e.cs.reply != nil {
		e.cs.reply(&sock.Msg{Type: sock.TypeCatalogAck, CatalogAck: a})
	}
}
