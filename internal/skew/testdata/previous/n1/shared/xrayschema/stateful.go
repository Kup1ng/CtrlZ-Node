package xrayschema

import "strings"

type transportState uint8

const (
	never transportState = iota
	always
	withH3
)

type statefulSet struct {
	protocols  map[string]bool
	transports map[string]transportState
}

func (t Table) Stateful(fragment []byte) bool {
	if t.rules == nil {
		return true
	}

	if r := t.Check(fragment, nil); len(r.Rejected) != 0 || len(r.Warnings) != 0 {
		return true
	}
	root, err := parse(fragment)
	if err != nil {
		return true
	}
	return t.rules().walk(root, false)
}

func (s statefulSet) transport(spelling string) (transportState, bool) {

	canon, ok := transportEnum().enum[strings.ToLower(strings.TrimSpace(spelling))]
	if !ok {
		return never, false
	}
	st, ok := s.transports[canon]
	return st, ok
}

func (s statefulSet) walk(v *val, inXhttp bool) bool {
	switch v.k {
	case 'a':
		for _, it := range v.items {
			if s.walk(it, inXhttp) {
				return true
			}
		}
	case 'o':
		xhttp := inXhttp
		for _, m := range v.members {
			if m.v.k != 's' {
				continue
			}
			switch {
			case strings.EqualFold(m.key, "protocol"):
				if s.protocols[strings.ToLower(m.v.s)] {
					return true
				}
			case strings.EqualFold(m.key, "method"), strings.EqualFold(m.key, "network"):
				switch st, ok := s.transport(m.v.s); {
				case ok && st == always:
					return true
				case ok && st == withH3:
					xhttp = true
				}
			}
		}
		for _, m := range v.members {
			if xhttp && strings.EqualFold(m.key, "alpn") && hasH3(m.v) {
				return true
			}
			if s.walk(m.v, xhttp) {
				return true
			}
		}
	}
	return false
}

func hasH3(v *val) bool {
	switch v.k {
	case 's':
		for _, p := range strings.Split(v.s, ",") {
			if strings.EqualFold(strings.TrimSpace(p), "h3") {
				return true
			}
		}
	case 'a':
		for _, it := range v.items {
			if it.k == 's' && hasH3(it) {
				return true
			}
		}
	}
	return false
}
