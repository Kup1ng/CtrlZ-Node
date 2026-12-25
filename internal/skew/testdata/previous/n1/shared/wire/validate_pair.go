package wire

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/netclass"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
	"github.com/Kup1ng/CtrlZ-Shared/zone"
)

func LocalUnboundID() [16]byte {
	return [16]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
}

func ZoneInput(pt *policyv1.PairTable) zone.BuildInput {
	if pt == nil {
		return zone.BuildInput{}
	}
	in := zone.BuildInput{
		Version: pt.Version,
		Global:  pt.GlobalPairId,
		Nodes:   make([]zone.BuildNode, 0, len(pt.Nodes)),
		Pairs:   make([]zone.BuildPair, 0, len(pt.Pairs)),
	}
	for _, n := range pt.Nodes {
		in.Nodes = append(in.Nodes, zone.BuildNode{
			ID:        n.GetNodeId(),
			DNSIP:     n.GetDnsIp(),
			Slot:      n.GetSlot(),
			Revoked:   len(n.GetSpkiSha256()) == 0,
			Withdrawn: n.GetDnsWithdrawn(),
		})
	}
	for _, p := range pt.Pairs {
		in.Pairs = append(in.Pairs, zone.BuildPair{ID: p.GetPairId(), Primary: p.GetPrimary(), Fallback: p.GetFallback()})
	}
	return in
}

func PushFlags(pt *policyv1.PairTable) map[zone.NodeID]bool {
	out := make(map[zone.NodeID]bool, len(pt.GetNodes()))
	for _, n := range pt.GetNodes() {
		if id := n.GetNodeId(); len(id) == 16 {
			out[zone.NodeID(id)] = n.GetDnsWithdrawn()
		}
	}
	return out
}

func ValidatePairTable(p *policyv1.PairTable) error {
	const w = "pair_table"
	if p == nil {
		return nil
	}
	if len(p.Nodes) > MaxNodes || len(p.Pairs) > MaxNodes*MaxNodes {
		return bad(reason.SizeCap, w, "too many nodes or pairs")
	}
	for _, n := range p.Nodes {

		if len(n.GetSpkiSha256()) != 0 {
			if err := lenIs(w, "spki_sha256", n.SpkiSha256, 32); err != nil {
				return err
			}
		}
		if _, err := zone.PairAddr("proxy_ip", n.GetProxyIp()); err != nil {
			return buildErr(w, err)
		}
	}
	if err := validateFreeIPs(p); err != nil {
		return err
	}
	for _, pr := range p.Pairs {
		if len(pr.GetLocationBitmap()) > MaxBitmapBytes {
			return bad(reason.SizeCap, w, "location_bitmap too large")
		}
	}
	if _, err := zone.Build(ZoneInput(p)); err != nil {
		return buildErr(w, err)
	}
	return nil
}

func validateFreeIPs(p *policyv1.PairTable) error {
	const w = "pair_table"
	taken := map[netip.Addr]bool{}
	for _, n := range p.Nodes {

		for _, b := range [][]byte{n.GetDnsIp(), n.GetProxyIp()} {
			if a, ok := netip.AddrFromSlice(b); ok {
				taken[a.Unmap()] = true

				for _, e := range netclass.EmbeddedV4(a) {
					taken[e] = true
				}
			}
		}
	}
	for _, n := range p.Nodes {
		b := n.GetFreeIp()
		if len(b) == 0 {
			continue
		}
		a, err := zone.PairAddr("free_ip", b)
		if err != nil {
			return buildErr(w, err)
		}
		if netclass.EmbedsIPv4(a) {
			return bad(reason.BadSection, w, "free_ip: IPv4-embedding address")
		}
		if taken[a] {
			return bad(reason.BadSection, w, "free_ip: duplicate address")
		}
		taken[a] = true
	}
	return nil
}

func buildErr(where string, err error) error {
	var be *zone.BuildError
	if !errors.As(err, &be) {
		return bad(reason.BadSection, where, "%v", err)
	}
	code := reason.BadSection
	switch be.Msg {
	case "too many nodes or pairs":
		code = reason.SizeCap
	case "pair names a node that is not in the table":
		code = reason.IndexRange
	}
	return bad(code, where, "%s: %s", be.Field, be.Msg)
}

func ValidatePairTablePush(p *policyv1.PairTable) error {
	if p == nil {
		return bad(reason.BadSection, "pair_table", "missing")
	}
	return ValidatePairTable(p)
}

func ValidatePeerView(b []byte) (*hubv1.PeerView, error) {
	const w = "peer_view"
	if len(b) > MaxPeerView {
		return nil, bad(reason.SizeCap, w, "%d bytes", len(b))
	}
	v := &hubv1.PeerView{}
	if len(b) == 0 {
		return v, nil
	}

	if peerEntries(b) > MaxNodes {
		return nil, bad(reason.SizeCap, w, "more than %d peers", MaxNodes)
	}
	if err := proto.Unmarshal(b, v); err != nil {
		return nil, bad(reason.BadSection, w, "not a PeerView: %v", err)
	}
	if len(v.Peers) > MaxNodes {
		return nil, bad(reason.SizeCap, w, "more than %d peers", MaxNodes)
	}
	seen := map[string]bool{}
	for _, p := range v.Peers {
		if err := lenIs(w, "node_id", p.GetNodeId(), 16); err != nil {
			return nil, err
		}
		if seen[string(p.NodeId)] {
			return nil, bad(reason.BadSection, w, "duplicate node_id")
		}
		seen[string(p.NodeId)] = true
		if p.Down && !p.Known {
			return nil, bad(reason.BadSection, w, "down is set while known is false")
		}
		if p.ProxyDown && !p.ProxyKnown {
			return nil, bad(reason.BadSection, w, "proxy_down is set while proxy_known is false")
		}
	}
	if _, ok := hubv1.PushRefusal_name[int32(v.LastRefusal)]; !ok {
		return nil, bad(reason.BadEnum, w, "last_refusal %d", v.LastRefusal)
	}
	return v, nil
}

func EncodePeerView(v *hubv1.PeerView) ([]byte, error) {
	return proto.MarshalOptions{Deterministic: true}.Marshal(v)
}

func peerEntries(b []byte) int {
	n := 0
	for len(b) > 0 {
		tag, tl := binary.Uvarint(b)
		if tl <= 0 {
			return n
		}
		b = b[tl:]
		var skip uint64
		switch tag & 7 {
		case 0:
			_, vl := binary.Uvarint(b)
			if vl <= 0 {
				return n
			}
			skip = uint64(vl)
		case 1:
			skip = 8
		case 2:
			l, vl := binary.Uvarint(b)
			if vl <= 0 || l > uint64(len(b)-vl) {
				return n
			}
			skip = uint64(vl) + l
			if tag>>3 == 2 {
				if n++; n > MaxNodes {
					return n
				}
			}
		case 5:
			skip = 4
		default:
			return n
		}
		if skip > uint64(len(b)) {
			return n
		}
		b = b[skip:]
	}
	return n
}
