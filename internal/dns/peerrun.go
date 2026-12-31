package dns

import "github.com/Kup1ng/CtrlZ-Node/internal/pairid"

// What the pair peer holds is memory of one dns process on one node (p4b-proxy 4.5). The table
// keeps it (grant/peermem.go); this tells it which node the served image names, and OnAgent which
// run of that node's dns the stream to it showed (peer_run).

// imagePair tells the table the pair peer of the served image. The image is read under the lock,
// after it was stored, so a late call never puts an older image's answer over a newer one's. A
// node that does not yet know its own id names none: it is told at a later pass.
func (g *Grants) imagePair() {
	g.pairMu.Lock()
	defer g.pairMu.Unlock()
	sv := g.h.srv.Load()
	self := g.facts().Self
	if sv == nil || self == ([16]byte{}) {
		return
	}
	peer, _ := pairid.Partner(sv.img.PairTable(), self)
	g.table.Pair(peer)
}
