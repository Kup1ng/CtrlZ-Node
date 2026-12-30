package querypath

import (
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/resolve"
)

// pathVerdict is what one reading of the resolve paths says: the list for
// Heartbeat.upstreams and the node's Isolated state. paths is Router.Health of
// the identified Router (nil with no Router), and left are the upstreams kept out
// of it because they point at a node, which are down by what they are and not by
// a check.
//
// A path not yet measured has no place in either answer. The wire has no third
// state (UpstreamHealth.healthy is a bool), so unmeasured travels as absent:
//
//   - with a healthy path, the measured paths are listed and the unmeasured left
//     out;
//   - with no healthy path and one still unmeasured, nothing is listed. A list of
//     the failed ones alone would read as "none of my paths works", which is rd of
//     SC 8a.4 and moves the answer to the pair peer (8a.6 row F2);
//   - with every path measured or left out and none healthy, all are listed, and
//     the node is Isolated.
//
// An empty list is what the hub and `ctrlz-admin nodes` already read as "says
// nothing of resolving": it is not rd, it does not count for the peer's side of
// rd, and it is no evidence for `ctrlz upgrade` that the node resolves.
func pathVerdict(paths []resolve.Health, left map[[16]byte]bool) (list []sock.Health, isolated bool) {
	healthy, unknown := false, false
	for _, h := range paths {
		healthy = healthy || h.Healthy
		unknown = unknown || h.Unknown
	}
	// No path at all is cut off too: every upstream of the config was left out.
	isolated = !healthy && !unknown
	if !healthy && unknown {
		return nil, isolated
	}
	for _, h := range paths {
		if h.Unknown {
			continue
		}
		list = append(list, sock.Health{ID: append([]byte(nil), h.ID[:]...), Healthy: h.Healthy, LatencyMS: h.LatencyMS})
	}
	for id := range left {
		list = append(list, sock.Health{ID: append([]byte(nil), id[:]...), Healthy: false})
	}
	return list, isolated
}

// resolvePaths reads the Router in use and the upstreams left out of it, as one
// pair: syncRouter changes both under j.mu.
func (j *Join) resolvePaths() ([]resolve.Health, map[[16]byte]bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	var hs []resolve.Health
	if r := j.be.r.Load(); r != nil {
		hs = r.Health()
	}
	return hs, j.loops // the map is replaced whole, never written again
}
