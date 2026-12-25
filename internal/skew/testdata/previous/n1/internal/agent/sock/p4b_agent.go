package sock

import (
	"errors"
	"fmt"
)

const (
	TypeLocations  = "locations"
	TypeGrantIn    = "grant_in"
	TypeGrantSent  = "grant_sent"
	TypeGrantRes   = "grant_res"
	TypeGrantOut   = "grant_out"
	TypeProxyState = "proxy_state"
)

const (
	MaxLocationConfigs = 64

	MaxDraining = 2*MaxLocationConfigs + 1

	MaxForward = 4 << 10
)

const (
	GrantAccepted = "accepted"
	GrantRefused  = "refused"
	GrantUnsent   = "unsent"
)

type LocationConfig struct {
	ID        []byte `json:"id"`
	Location  uint32 `json:"loc"`
	Socks     string `json:"socks"`
	Exit      []byte `json:"exit"`
	Priority  uint32 `json:"prio"`
	Healthy   bool   `json:"ok"`
	LatencyMS uint32 `json:"ms"`
}

type Locations struct {
	Guard    bool             `json:"guard"`
	Direct   string           `json:"direct,omitempty"`
	Draining []string         `json:"draining,omitempty"`
	Configs  []LocationConfig `json:"configs"`
}

type GrantIn struct {
	Sender  []byte `json:"sender"`
	Forward []byte `json:"fwd"`
}

type GrantOut struct {
	Forward []byte `json:"fwd"`
}

type GrantRes struct {
	GrantID  []byte `json:"gid"`
	Accepted bool   `json:"ok"`
}

type GrantSent struct {
	GrantID []byte `json:"gid"`
	Result  string `json:"res"`
}

type ProxyState struct {
	DNSBind   string `json:"dns_bind,omitempty"`
	Listening bool   `json:"listening"`
	Open      uint32 `json:"open"`
	Full      bool   `json:"full"`
}

func isP4bType(t string) bool {
	switch t {
	case TypeLocations, TypeGrantIn, TypeGrantSent, TypeGrantRes, TypeGrantOut, TypeProxyState:
		return true
	}
	return false
}

func Check(m *Msg) error { return checkEnvelope(m) }

func checkEnvelope(m *Msg) error {
	if isP5Type(m.Type) {
		if m.hasP4Field() || m.hasP4bField() || m.hasP6Field() {
			return errors.New("sock: a P5 frame carries another generation's field")
		}
		return checkP5(m)
	}
	if isP6Type(m.Type) {
		if m.hasP4Field() || m.hasP4bField() || m.hasP5Field() {
			return errors.New("sock: a P6 frame carries another generation's field")
		}
		return checkP6(m)
	}
	if isP4bType(m.Type) {
		if m.hasP4Field() || m.hasP5Field() || m.hasP6Field() {
			return errors.New("sock: a P4b frame carries a P4 field")
		}
		return checkP4b(m)
	}
	if m.hasP4bField() || m.hasP5Field() || m.hasP6Field() {
		return errors.New("sock: a P4 frame carries a P4b field")
	}
	return nil
}

func (m *Msg) hasP4bField() bool {
	return m.Locations != nil || m.GrantIn != nil || m.GrantSent != nil ||
		m.GrantRes != nil || m.GrantOut != nil || m.ProxyState != nil
}

func (m *Msg) hasP4Field() bool {
	return m.Hello != nil || m.Image != nil || m.Table != nil || m.Facts != nil ||
		m.ZoneKey != nil || m.Config != nil || m.Revocations != nil || m.Acme != nil || m.RoleHold != nil ||
		m.ImageAck != nil || m.FreeCounts != nil || m.Activity != nil ||
		m.Stats != nil || m.Outbound != nil
}

func checkP4b(m *Msg) error {
	return one(m.Type,
		field{TypeLocations, m.Locations != nil, func() error { return m.Locations.check() }},
		field{TypeGrantIn, m.GrantIn != nil, func() error {
			if err := lenIs("sender", m.GrantIn.Sender, 16); err != nil {
				return err
			}
			return forwardOK(m.GrantIn.Forward)
		}},
		field{TypeGrantOut, m.GrantOut != nil, func() error { return forwardOK(m.GrantOut.Forward) }},
		field{TypeGrantRes, m.GrantRes != nil, func() error { return lenIs("grant_id", m.GrantRes.GrantID, 16) }},
		field{TypeGrantSent, m.GrantSent != nil, func() error {
			if err := lenIs("grant_id", m.GrantSent.GrantID, 16); err != nil {
				return err
			}
			switch m.GrantSent.Result {
			case GrantAccepted, GrantRefused, GrantUnsent:
				return nil
			}
			return errors.New("sock: grant_sent result is not one of the three")
		}},
		field{TypeProxyState, m.ProxyState != nil, func() error {
			if m.ProxyState.DNSBind == "" {
				return nil
			}

			return ipOnly("dns_bind", m.ProxyState.DNSBind)
		}},
	)
}

func forwardOK(b []byte) error {
	if len(b) == 0 {
		return errors.New("sock: an empty forward")
	}
	return lenMax("forward", len(b), MaxForward)
}

func (l *Locations) check() error {
	if len(l.Configs) > MaxLocationConfigs {
		return errors.New("sock: more configs than a node may have")
	}
	if len(l.Draining) > MaxDraining {
		return errors.New("sock: too many draining addresses")
	}
	if l.Direct != "" {
		if err := ipPort("direct", l.Direct); err != nil {
			return err
		}
	}
	for _, d := range l.Draining {
		if err := ipPort("draining", d); err != nil {
			return err
		}
	}
	seen := make(map[string]struct{}, len(l.Configs))
	for i := range l.Configs {
		c := &l.Configs[i]
		if err := lenIs("config id", c.ID, 16); err != nil {
			return err
		}
		if err := lenIs("exit", c.Exit, 8); err != nil {
			return err
		}
		if err := ipPort("socks", c.Socks); err != nil {
			return err
		}

		if _, dup := seen[string(c.ID)]; dup {
			return fmt.Errorf("sock: config %d repeats an id", i)
		}
		seen[string(c.ID)] = struct{}{}
	}
	return nil
}
