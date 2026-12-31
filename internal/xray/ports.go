package xray

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/hostcheck"
)

var _ agent.PortCaller = (*Manager)(nil)

// CalledPorts are the server ports of the exits, for the host filter check (p6-ops 7.5). It is
// read on the agent's goroutine, so it takes what the loop left and waits for nothing.
func (m *Manager) CalledPorts() []hostcheck.PortRange {
	if p := m.called.Load(); p != nil {
		return *p
	}
	return nil
}

// notePorts reads both the wanted configs and what runs: an agent started while the panel was
// away has no wanted config yet and still dials the exits of its slot.
func (m *Manager) notePorts() {
	var out []hostcheck.PortRange
	for _, c := range m.wanted {
		out = append(out, portsOf(c.Fragment)...)
	}
	for _, r := range m.st.Running {
		out = append(out, portsOf(r.Frag)...)
	}
	m.called.Store(&out)
}

// portsOf is every port a fragment dials: the server of each outbound, and the range a
// Hysteria link hops over.
func portsOf(frag []byte) []hostcheck.PortRange {
	var out []hostcheck.PortRange
	for _, o := range outboundsOf(frag) {
		if p := hopOf(o).port; p > 0 && p <= 65535 {
			out = append(out, hostcheck.PortRange{Lo: uint32(p), Hi: uint32(p)})
		}
		masks, _ := sub(sub(o, "streamSettings"), "finalmask")["udp"].([]any)
		for _, v := range masks {
			mask, _ := v.(map[string]any)
			if !strings.EqualFold(str(mask, "type"), "udphop") {
				continue
			}
			if r, ok := hopRange(sub(mask, "settings")["remotePorts"]); ok {
				out = append(out, r)
			}
		}
	}
	return out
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
