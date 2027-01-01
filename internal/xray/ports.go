package xray

import (
	"encoding/json"
	"maps"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/hostcheck"
)

var _ agent.PortCaller = (*Manager)(nil)

// dialEntry is what one fragment dials, kept while a fragment with the same bytes is read.
type dialEntry struct {
	d    dialled
	pass uint64 // the last pass of notePorts that read it
}

// dialled is what a set of fragments dials from the host: the ports used over UDP alone, the
// others, and the servers given as addresses.
type dialled struct {
	both, udp []hostcheck.PortRange
	addrs     []netip.Addr
}

// CalledPorts are the server ports of the exits, for the host filter check (p6-ops 7.5). It is
// read on the agent's goroutine, so it takes what the loop left and waits for nothing.
func (m *Manager) CalledPorts() (both, udp []hostcheck.PortRange) {
	if d := m.called.Load(); d != nil {
		return d.both, d.udp
	}
	return nil, nil
}

// CalledAddrs are the exit servers given as addresses, for the same check.
func (m *Manager) CalledAddrs() []netip.Addr {
	if d := m.called.Load(); d != nil {
		return d.addrs
	}
	return nil
}

// notePorts reads both the wanted configs and what still carries connections: an agent started
// while the panel was away has no wanted config yet and still dials the exits of its slot, and
// an exit that was switched away from is dialled until its drain ends.
//
// It runs at every tick, so a fragment is parsed once: what it dials is kept by the fragment's
// bytes, which cannot go stale, and dropped by the first pass that does not read it.
func (m *Manager) notePorts() {
	if m.dials == nil {
		m.dials = map[string]*dialEntry{}
	}
	m.dialPass++
	var d dialled
	add := func(frag []byte) {
		e := m.dials[string(frag)]
		if e == nil {
			e = &dialEntry{d: dialsOf(frag)}
			m.dials[string(frag)] = e
		}
		e.pass = m.dialPass
		d.both, d.udp, d.addrs = append(d.both, e.d.both...), append(d.udp, e.d.udp...), append(d.addrs, e.d.addrs...)
	}
	for _, c := range m.wanted {
		add(c.Fragment)
	}
	for _, r := range m.st.Running {
		add(r.Frag)
	}
	for _, r := range m.st.Retired {
		add(r.Rec.Frag)
	}
	if dr := m.st.Drain; dr != nil {
		for _, r := range dr.Running {
			add(r.Frag)
		}
	}
	maps.DeleteFunc(m.dials, func(_ string, e *dialEntry) bool { return e.pass != m.dialPass })
	m.called.Store(&d)
}

// dialsOf is what a fragment dials from the host: the server of each outbound, and the range a
// Hysteria link hops over.
func dialsOf(frag []byte) (d dialled) {
	outs := outboundsOf(frag)
	for _, o := range outs {
		if tunnelled(outs, o) {
			continue
		}
		h := hopOf(o)
		if ip, err := netip.ParseAddr(h.host); err == nil {
			d.addrs = append(d.addrs, ip.Unmap())
		}
		if p := h.port; p > 0 && p <= 65535 {
			r := hostcheck.PortRange{Lo: uint32(p), Hi: uint32(p)}
			switch str(o, "protocol") {
			case "hysteria", "wireguard":
				d.udp = append(d.udp, r)
			default:
				d.both = append(d.both, r)
			}
		}
		masks, _ := sub(sub(o, "streamSettings"), "finalmask")["udp"].([]any)
		for _, v := range masks {
			mask, _ := v.(map[string]any)
			if !strings.EqualFold(str(mask, "type"), "udphop") {
				continue
			}
			if r, ok := hopRange(sub(mask, "settings")["remotePorts"]); ok {
				d.udp = append(d.udp, r)
			}
		}
	}
	return d
}

// tunnelled reports an outbound whose server is reached inside another outbound's connection,
// so its port is on no packet of the host: its dialerProxy names a proxy. freedom is no tunnel,
// it sends to the server it is handed (the usual way to fragment a TLS hello).
func tunnelled(outs []map[string]any, o map[string]any) bool {
	tag := str(sub(sub(o, "streamSettings"), "sockopt"), "dialerProxy")
	if tag == "" {
		return false
	}
	for _, next := range outs {
		if str(next, "tag") == tag {
			return str(next, "protocol") != "freedom"
		}
	}
	return false
}

// hopRange reads remotePorts: a number, or "x" or "x-y" as a string.
func hopRange(v any) (hostcheck.PortRange, bool) {
	s, _ := v.(string)
	if n, ok := v.(json.Number); ok {
		s = n.String()
	}
	a, b, two := strings.Cut(s, "-")
	if !two {
		b = a
	}
	lo, errLo := strconv.ParseUint(strings.TrimSpace(a), 10, 16)
	hi, errHi := strconv.ParseUint(strings.TrimSpace(b), 10, 16)
	return hostcheck.PortRange{Lo: uint32(lo), Hi: uint32(hi)}, errLo == nil && errHi == nil && lo <= hi
}
