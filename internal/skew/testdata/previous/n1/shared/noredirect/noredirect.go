package noredirect

import (
	"errors"
	"fmt"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/rules"
)

const MaxLabels = 8

type Scope uint8

const (
	ScopeDomain Scope = 1

	ScopeHost Scope = 2
)

type List interface {
	Scope(suffix names.Name) (domain, host bool)
}

type Entries map[string]Scope

func (e Entries) Scope(suffix names.Name) (domain, host bool) {
	s := e[suffix.String()]
	return s == ScopeDomain, s == ScopeHost
}

func FromTable(t *gtable.Table) (List, error) {
	if t == nil {
		return nil, errors.New("noredirect: no table")
	}
	if t.Kind() != gtable.KindNoRedirect {
		return nil, fmt.Errorf("noredirect: a table of kind %d is not the never-proxied list", t.Kind())
	}
	return tableList{t}, nil
}

type tableList struct{ t *gtable.Table }

func (l tableList) Scope(suffix names.Name) (domain, host bool) {
	if suffix.Labels() > l.t.MaxLabels() {
		return false, false
	}
	h := names.Hash64(l.t.Key(), suffix.Wire())
	return l.t.Contains(names.SuffixKey(h)), l.t.Contains(names.ExactKey(h))
}

const (
	tldIR   = "ir"
	tldIran = "xn--mgba3a4f16a"
)

func iranianTLD(label []byte) bool {
	s := string(label)
	return s == tldIR || s == tldIran
}

func Suffixes(n names.Name) []string {
	var out []string
	for _, k := range n.Suffixes(MaxLabels) {
		s, err := names.FromCanonicalWire(n.SuffixWire(k))
		if err != nil {
			continue
		}
		out = append(out, s.String())
	}
	return out
}

func Name(n names.Name, e Entries) bool { return NameIn(n, e) }

func NameIn(n names.Name, l List) bool {
	if n.Labels() == 0 {
		return false
	}
	if iranianTLD(n.Label(n.Labels() - 1)) {
		return true
	}
	for _, k := range n.Suffixes(MaxLabels) {
		s, err := names.FromCanonicalWire(n.SuffixWire(k))
		if err != nil {
			continue
		}
		if l == nil {
			continue
		}
		domain, host := l.Scope(s)

		if domain || (host && k == n.Labels()) {
			return true
		}
	}
	return false
}

func literal(p rules.Pattern) (names.Name, bool) {
	switch p.Kind {
	case rules.KindDomain, rules.KindSubdomains, rules.KindGlob:
		n, err := names.FromCanonicalWire(p.LiteralSuffix())
		return n, err == nil
	}
	return names.Name{}, false
}

func PatternSuffixes(p rules.Pattern) []string {
	n, ok := literal(p)
	if !ok {
		return nil
	}
	return Suffixes(n)
}

func Pattern(p rules.Pattern, e Entries) bool {
	switch p.Kind {
	case rules.KindDestCC:
		return !p.Negated && string(p.CC[:]) == "IR"
	case rules.KindDomain:
		n, ok := literal(p)
		return ok && Name(n, e)
	case rules.KindSubdomains, rules.KindGlob:
		n, ok := literal(p)
		if !ok || n.Labels() == 0 {
			return false
		}
		if iranianTLD(n.Label(n.Labels() - 1)) {
			return true
		}
		for _, k := range n.Suffixes(MaxLabels) {
			s, err := names.FromCanonicalWire(n.SuffixWire(k))
			if err == nil && e[s.String()] == ScopeDomain {
				return true
			}
		}
	}
	return false
}
