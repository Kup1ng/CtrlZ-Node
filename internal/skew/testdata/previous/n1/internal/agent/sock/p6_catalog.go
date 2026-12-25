package sock

import (
	"errors"
	"path"
	"strings"

	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

const (
	TypeCatalog    = "catalog"
	TypeCatalogAck = "catalog_ack"
	TypeGeoIP      = "geoip"
)

const (
	MaxCatalogRef = wire.MaxCatalogRef

	MaxCatalogPaths = wire.MaxCatalogTables

	MaxPathLen = 4096
)

type Catalog struct {
	Ref   []byte   `json:"ref"`
	Paths []string `json:"paths"`
}

type CatalogAck struct {
	Version uint64 `json:"v"`
	Err     string `json:"err,omitempty"`
}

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

func absPath(name, p string) error {
	if p == "" || len(p) > MaxPathLen || !path.IsAbs(p) || path.Clean(p) != p || strings.IndexFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return errors.New("sock: " + name + " is not a clean absolute path")
	}
	return nil
}
