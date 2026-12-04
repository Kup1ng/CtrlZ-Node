package sock

import (
	"errors"
	"path"
	"strings"

	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// The P6 types of agent.sock (p6-catalog 11.3, 10.1).
//
//	agent -> dns: catalog (a state slot: the reference of the set in use and the path of
//	              each of its files), geoip (a state slot: the paths of the Country and ASN
//	              files)
//	dns -> agent: catalog_ack (the version dns serves from, or the code of a refusal)
//
// Why state slots. A dns that restarts must get both again from the snapshot, before
// the image (snapshotOrder), so that the first query it serves already has the set the
// agent judged usable. Why not P4b types: a reference can hold 2,000 rewrites and its
// frame must not be held to the 1 MiB of a P4b frame, so these keep agent.sock's own
// caps, with the one-field rule and the no-trailing rule of the P4b types.
const (
	TypeCatalog    = "catalog"
	TypeCatalogAck = "catalog_ack"
	TypeGeoIP      = "geoip"
)

// Caps of the P6 messages. They bound what a broken peer can make the receiver hold;
// the reference itself is judged by wire.ValidateCatalog where it is used.
const (
	// MaxCatalogRef bounds a marshalled CatalogRef: 2,000 rewrites of at most 255+30
	// bytes, a few hundred tables and locations, with room to spare.
	// MaxCatalogRef and MaxCatalogPaths are the shared constants and not copies: wire.ValidateCatalog
	// judges a reference against the same numbers, so a set it accepts is never one that this
	// socket refuses (N1C-r1-7).
	MaxCatalogRef = wire.MaxCatalogRef
	// MaxCatalogPaths bounds the paths of one catalog message: a table each, and a
	// version has a few dozen (20 filters of up to 3 modes, and 3 more).
	MaxCatalogPaths = wire.MaxCatalogTables
	// MaxPathLen is the longest path either message carries (PATH_MAX).
	MaxPathLen = 4096
)

// Catalog is the set the agent judged usable. Ref is the marshalled policyv1.CatalogRef
// and Paths holds the path of each of its Tables, in the order of Tables (a path per
// table, none for rewrites: those are in the reference). dns checks every path against
// the place the agent keeps the files, so a path that is not one of them opens nothing.
type Catalog struct {
	Ref   []byte   `json:"ref"`
	Paths []string `json:"paths"`
}

// CatalogAck is dns's answer to catalog. Version is the catalog_version of the message
// it answers. Err is empty when dns opened the set and now serves from it, else a code
// of the node's own ("path", "reference", "open", "set") that says why it did not; the
// set dns held before stays in use. The Heartbeat's catalog_version is the last
// Version acknowledged with no Err.
type CatalogAck struct {
	Version uint64 `json:"v"`
	Err     string `json:"err,omitempty"`
}

// GeoIP gives dns the Country and ASN files of the geoip bundle the agent installed.
// Both are absolute paths. dns opens both under recover and swaps the pair in one step,
// or leaves the pair it has (internal/geo).
type GeoIP struct {
	Country string `json:"country"`
	ASN     string `json:"asn"`
}

func isP6Type(t string) bool {
	switch t {
	case TypeCatalog, TypeCatalogAck, TypeGeoIP:
		return true
	}
	return false
}

func (m *Msg) hasP6Field() bool {
	return m.Catalog != nil || m.CatalogAck != nil || m.GeoIP != nil
}

// checkP6 validates the P6 types of a Msg.
func checkP6(m *Msg) error {
	return one(m.Type,
		field{TypeCatalog, m.Catalog != nil, func() error { return m.Catalog.check() }},
		field{TypeCatalogAck, m.CatalogAck != nil, func() error { return m.CatalogAck.check() }},
		field{TypeGeoIP, m.GeoIP != nil, func() error { return m.GeoIP.check() }},
	)
}

func (c *Catalog) check() error {
	if len(c.Ref) == 0 {
		return errors.New("sock: a catalog message without a reference")
	}
	if err := lenMax("catalog reference", len(c.Ref), MaxCatalogRef); err != nil {
		return err
	}
	if len(c.Paths) > MaxCatalogPaths {
		return errors.New("sock: more catalog paths than a version has tables")
	}
	for _, p := range c.Paths {
		if err := absPath("catalog path", p); err != nil {
			return err
		}
	}
	return nil
}

func (a *CatalogAck) check() error {
	if a.Err == "" {
		return nil
	}
	return reasonName("catalog_ack err", a.Err)
}

func (g *GeoIP) check() error {
	if err := absPath("geoip country path", g.Country); err != nil {
		return err
	}
	return absPath("geoip asn path", g.ASN)
}

// absPath checks a path that names a file on this host (slash separated, a node is Linux): absolute, in its clean form (no
// "..", no double slash), at most PATH_MAX, and no NUL or control byte. It judges the
// text only; where the path may point is the receiver's rule.
func absPath(name, p string) error {
	if p == "" || len(p) > MaxPathLen || !path.IsAbs(p) || path.Clean(p) != p || strings.IndexFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return errors.New("sock: " + name + " is not a clean absolute path")
	}
	return nil
}
