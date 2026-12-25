package querypath

import (
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/route"

	"github.com/Kup1ng/CtrlZ-Node/internal/catalog"
)

// setSites answers geosite membership from the catalogue set in force at the moment of the
// question (p6-catalog 11.4): geosite:ir and geosite:svc-<wire>. It reads the pointer on every
// call instead of keeping a set, so a Router built once keeps following the swaps, and a node
// with no set answers no.
type setSites struct {
	src interface{ Catalog() *catalog.Set }
}

func (s setSites) Has(tag string, n *names.Name) bool {
	set := s.src.Catalog()
	return set != nil && set.Has(tag, n)
}

var _ route.GeoSites = setSites{}
