package dns

import "time"

// The bounds of the memory of names with no A (p4b-proxy 5.3, 12, all D31). At a bound the
// account's marks, or all of them, are forgotten, which costs one lookup each.
const (
	maxNoAAccount = 1024
	maxNoA        = 8192
)

// noAMark is the 60 s memory of a name that had no A at its last lookup.
type noAMark struct {
	at    time.Time
	gated bool // the Sanity Gate refused it, for a class other than injected
}

// noAMarks holds the marks by the account the lookup was made for and then the name: one tenant's
// failed lookup (its own upstream share, its source, its luck with a deadline) never decides where
// another's connection to the same name goes (T404-SEC-2). The zero value is empty. Grants.mu
// guards it.
type noAMarks struct {
	by map[[16]byte]map[string]noAMark
	n  int
}

func (m *noAMarks) get(account [16]byte, name string) (noAMark, bool) {
	mk, ok := m.by[account][name]
	return mk, ok
}

func (m *noAMarks) put(account [16]byte, name string, mk noAMark) {
	of := m.by[account]
	if _, ok := of[name]; ok {
		of[name] = mk
		return
	}
	if len(of) >= maxNoAAccount {
		m.n -= len(of)
		delete(m.by, account)
		of = nil
	}
	if m.n >= maxNoA {
		m.by, m.n, of = nil, 0, nil
	}
	if m.by == nil {
		m.by = map[[16]byte]map[string]noAMark{}
	}
	if of == nil {
		of = map[string]noAMark{}
		m.by[account] = of
	}
	of[name] = mk
	m.n++
}
