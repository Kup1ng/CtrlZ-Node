package blob

import (
	"crypto/sha256"
	"encoding/binary"
	"sort"

	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/rules"
)

var le = binary.LittleEndian

const (
	Magic     = "CZPB"
	Major     = 1
	Minor     = 0
	HeaderLen = 48

	MaxSize = 64 << 20

	MaxBucket = 64

	MaxPlainRun = 8

	NoTarget = 0xFFFFFFFF
	maxSecs  = 32
)

const (
	SecOPTS = 1
	SecDFLT = 2
	SecTARG = 3
	SecLSET = 4
	SecSTRS = 5
	SecRULE = 6
	SecPLIX = 7
	SecWBKT = 8
	SecWILD = 9
	SecGEOR = 10
	SecSVCS = 11
	SecFLTS = 12
	numSecs = 13
)

const (
	sizeOPTS = OptsSize
	sizeDFLT = 8
	sizeTARG = 40
	sizeRULE = 40
	sizePLIX = 16
	sizeWBKT = 16
	sizeWILD = 8
	sizeGEOR = 16
	sizeSVCS = 16
	sizeFLTS = 4
)

func recSize(id int) int {
	switch id {
	case SecOPTS:
		return sizeOPTS
	case SecDFLT:
		return sizeDFLT
	case SecTARG:
		return sizeTARG
	case SecRULE:
		return sizeRULE
	case SecPLIX:
		return sizePLIX
	case SecWBKT:
		return sizeWBKT
	case SecWILD:
		return sizeWILD
	case SecGEOR:
		return sizeGEOR
	case SecSVCS:
		return sizeSVCS
	case SecFLTS:
		return sizeFLTS
	}
	return 0
}

func secName(id int) string {
	n := [...]string{"", "OPTS", "DFLT", "TARG", "LSET", "STRS", "RULE", "PLIX", "WBKT", "WILD", "GEOR", "SVCS", "FLTS"}
	if id >= 0 && id < len(n) {
		return n[id]
	}
	return "unknown"
}

const (
	FlagHasDestGeo = 1 << 0
	FlagExplicit   = 1 << 1
)

const (
	RuleDoNotLog            = 1 << 0
	RuleLocationUnavailable = 1 << 1
)

type Header struct {
	Major, Minor  uint16
	SectionCount  uint32
	TotalLen      uint64
	RuleCount     uint32
	WildCount     uint32
	MaxLabels     uint8
	Flags         uint8
	DisabledUntil int64
}

func (h Header) HasDestGeo() bool { return h.Flags&FlagHasDestGeo != 0 }

func (h Header) Explicit() bool { return h.Flags&FlagExplicit != 0 }

type Rule struct {
	ID        [16]byte
	ExpiresAt int64
	NameOff   uint32
	NameLen   uint16
	Kind      rules.Kind
	Action    Action
	Flags     uint8
	Target    uint32
}

func (r *Rule) Expired(now int64) bool { return r.ExpiresAt != 0 && now >= r.ExpiresAt }

type Wild struct {
	Rule     uint32
	Kind     rules.Kind
	Labels   uint8
	LitBytes uint16
}

type Geo struct {
	Class   uint8
	Negated bool
	CC      [2]byte
	ASN     uint32
	Rule    uint32
}

type Service struct {
	Wire   uint32
	Action Action
	Flags  uint8
	Target uint32
}

type Target struct {
	Kind     TargetKind
	HasV4    bool
	HasV6    bool
	Location uint16
	SetOff   uint32
	HostOff  uint32
	HostLen  uint16
	V4       [4]byte
	V6       [16]byte
}

type Profile struct {
	data []byte
	hdr  Header
	sec  [numSecs][]byte
	opts Options
	dflt Action
	dtgt uint32
	hash [32]byte
}

func (p *Profile) Hash() [32]byte { return p.hash }

func (p *Profile) Bytes() []byte { return p.data }

func (p *Profile) Header() Header { return p.hdr }

func (p *Profile) Options() *Options { return &p.opts }

func (p *Profile) DisabledUntil() int64 { return p.hdr.DisabledUntil }

func (p *Profile) Active(now int64) bool { return now >= p.hdr.DisabledUntil }

func (p *Profile) Default() (Action, uint32) { return p.dflt, p.dtgt }

func (p *Profile) RuleCount() int { return len(p.sec[SecRULE]) / sizeRULE }

func (p *Profile) Rule(i int) Rule {
	b := p.sec[SecRULE][i*sizeRULE:]
	var r Rule
	copy(r.ID[:], b[0:16])
	r.ExpiresAt = int64(le.Uint64(b[16:]))
	r.NameOff = le.Uint32(b[24:])
	r.NameLen = le.Uint16(b[28:])
	r.Kind = rules.Kind(b[30])
	r.Action = Action(b[31])
	r.Flags = b[32]
	r.Target = le.Uint32(b[36:])
	return r
}

func (p *Profile) Str(off uint32, n uint16) []byte {
	return p.sec[SecSTRS][off : uint32(off)+uint32(n)]
}

func (p *Profile) RuleName(r *Rule) []byte { return p.Str(r.NameOff, r.NameLen) }

func (p *Profile) TargetCount() int { return len(p.sec[SecTARG]) / sizeTARG }

func (p *Profile) Target(i uint32) Target {
	b := p.sec[SecTARG][int(i)*sizeTARG:]
	var t Target
	t.Kind = TargetKind(b[0])
	t.HasV4 = b[1]&1 != 0
	t.HasV6 = b[1]&2 != 0
	t.Location = le.Uint16(b[2:])
	t.SetOff = le.Uint32(b[4:])
	t.HostOff = le.Uint32(b[8:])
	t.HostLen = le.Uint16(b[12:])
	copy(t.V4[:], b[16:20])
	copy(t.V6[:], b[20:36])
	return t
}

func (p *Profile) LocSet(off uint32) []uint16 {
	b := p.sec[SecLSET][off:]
	n := int(le.Uint16(b))
	out := make([]uint16, n)
	for i := range out {
		out[i] = le.Uint16(b[2+2*i:])
	}
	return out
}

func (p *Profile) PlainRules(h uint64, yield func(rule int) bool) {
	b := p.sec[SecPLIX]
	n := len(b) / sizePLIX
	i := sort.Search(n, func(i int) bool { return le.Uint64(b[i*sizePLIX:]) >= h })
	for ; i < n && le.Uint64(b[i*sizePLIX:]) == h; i++ {
		if !yield(int(le.Uint32(b[i*sizePLIX+8:]))) {
			return
		}
	}
}

func (p *Profile) WildBucket(h uint64) (first, count int, ok bool) {
	b := p.sec[SecWBKT]
	n := len(b) / sizeWBKT
	i := sort.Search(n, func(i int) bool { return le.Uint64(b[i*sizeWBKT:]) >= h })
	if i < n && le.Uint64(b[i*sizeWBKT:]) == h {
		return int(le.Uint32(b[i*sizeWBKT+8:])), int(le.Uint32(b[i*sizeWBKT+12:])), true
	}
	return 0, 0, false
}

func (p *Profile) Wild(i int) Wild {
	b := p.sec[SecWILD][i*sizeWILD:]
	return Wild{Rule: le.Uint32(b[0:]), Kind: rules.Kind(b[4]), Labels: b[5], LitBytes: le.Uint16(b[6:])}
}

func (p *Profile) GeoCount() int { return len(p.sec[SecGEOR]) / sizeGEOR }

func (p *Profile) Geo(i int) Geo {
	b := p.sec[SecGEOR][i*sizeGEOR:]
	return Geo{Class: b[0], Negated: b[1] != 0, CC: [2]byte{b[2], b[3]}, ASN: le.Uint32(b[4:]), Rule: le.Uint32(b[8:])}
}

func (p *Profile) ServiceCount() int { return len(p.sec[SecSVCS]) / sizeSVCS }

func (p *Profile) service(i int) Service {
	b := p.sec[SecSVCS][i*sizeSVCS:]
	return Service{Wire: le.Uint32(b[0:]), Action: Action(b[4]), Flags: b[5], Target: le.Uint32(b[8:])}
}

func (p *Profile) Service(wire uint32) (Service, bool) {
	n := p.ServiceCount()
	i := sort.Search(n, func(i int) bool { return le.Uint32(p.sec[SecSVCS][i*sizeSVCS:]) >= wire })
	if i < n {
		if s := p.service(i); s.Wire == wire {
			return s, true
		}
	}
	return Service{}, false
}

func (p *Profile) FilterCount() int { return len(p.sec[SecFLTS]) / sizeFLTS }

func (p *Profile) Filter(i int) (id, mode uint16) {
	b := p.sec[SecFLTS][i*sizeFLTS:]
	return le.Uint16(b[0:]), le.Uint16(b[2:])
}

func (p *Profile) LiteralSuffixOf(r *Rule) []byte {
	pat := rules.Pattern{Kind: r.Kind, Wire: p.RuleName(r)}
	return pat.LiteralSuffix()
}

func WildMatches(kind rules.Kind, pattern []byte, n *names.Name) bool {
	switch kind {
	case rules.KindSubdomains:
		pn, err := names.FromCanonicalWire(pattern)
		if err != nil || n.Labels() <= pn.Labels() {
			return false
		}
		return string(n.SuffixWire(pn.Labels())) == string(pattern)
	case rules.KindGlob:
		pn, err := names.FromCanonicalWire(pattern)
		if err != nil || n.Labels() != pn.Labels() {
			return false
		}
		for i := 0; i < pn.Labels(); i++ {
			if !globLabel(pn.Label(i), n.Label(i)) {
				return false
			}
		}
		return true
	}
	return false
}

func globLabel(pat, lbl []byte) bool {
	star := -1
	for i, c := range pat {
		if c == '*' {
			star = i
			break
		}
	}
	if star < 0 {
		return string(pat) == string(lbl)
	}
	pre, post := pat[:star], pat[star+1:]
	if len(lbl) < len(pre)+len(post) {
		return false
	}
	return string(lbl[:len(pre)]) == string(pre) && string(lbl[len(lbl)-len(post):]) == string(post)
}

func contentHash(data []byte) [32]byte { return sha256.Sum256(data) }
