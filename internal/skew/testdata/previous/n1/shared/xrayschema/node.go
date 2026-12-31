package xrayschema

import "strings"

type kind uint8

const (
	kObj kind = iota + 1
	kArr
	kBool
	kInt
	kRange
	kEnum
	kHost
	kHostPort
	kText
	kPath
	kHeaders
	kUUIDText
	kKey32
	kKey32URL
	kIP
	kPins
	kShortID
	kSpiderX
	kOneOf
	kDialer
	kDropped
	kPrefix
	kHTTPHost
)

type node struct {
	k kind

	fields map[string]*node

	alias map[string]string
	elem  *node

	minN, maxN int

	enum     map[string]string
	soft     bool
	softVals map[string]bool

	selKey, selOn string
	sel           map[string]*node

	lim *limit

	multi bool

	alts []*node

	zeroOnly bool

	strOnly bool

	firstOnly bool

	required []string

	forceTrue []string

	post func(v *val) (key, why string)
}

type fd struct {
	key string
	n   *node
}

func f(key string, n *node) fd { return fd{key, n} }

func obj(fs ...fd) *node {
	n := &node{k: kObj, fields: make(map[string]*node, len(fs))}
	for _, x := range fs {
		n.fields[x.key] = x.n
	}
	return n
}

func (n *node) aliased(key, old string) *node {
	if n.alias == nil {
		n.alias = map[string]string{}
	}
	n.alias[old] = key
	return n
}

func (n *node) postChecked(fn func(v *val) (string, string)) *node {
	n.post = fn
	return n
}

func (n *node) forcing(keys ...string) *node {
	n.forceTrue = append(n.forceTrue, keys...)
	return n
}

func (n *node) needing(keys ...string) *node {
	n.required = append(n.required, keys...)
	return n
}

func arrN(minN, maxN int, elem *node) *node {
	return &node{k: kArr, elem: elem, minN: minN, maxN: maxN}
}

func boolean() *node      { return &node{k: kBool} }
func host() *node         { return &node{k: kHost} }
func hostPort() *node     { return &node{k: kHostPort} }
func text() *node         { return &node{k: kText} }
func path() *node         { return &node{k: kPath} }
func uuidText() *node     { return &node{k: kUUIDText} }
func key32() *node        { return &node{k: kKey32} }
func key32URL() *node     { return &node{k: kKey32URL} }
func ipOrPrefix() *node   { return &node{k: kIP} }
func prefixOnly() *node   { return &node{k: kPrefix} }
func httpHost() *node     { return &node{k: kHTTPHost} }
func pins() *node         { return &node{k: kPins} }
func shortID() *node      { return &node{k: kShortID} }
func spiderX() *node      { return &node{k: kSpiderX} }
func dialerTag() *node    { return &node{k: kDialer} }
func dropped() *node      { return &node{k: kDropped} }
func droppedZero() *node  { return &node{k: kDropped, zeroOnly: true} }
func droppedFirst() *node { return &node{k: kDropped, firstOnly: true} }

func headers() *node      { return &node{k: kHeaders} }
func headersMulti() *node { return &node{k: kHeaders, multi: true} }

func oneOf(alts ...*node) *node { return &node{k: kOneOf, alts: alts} }

func enumOf(soft bool, vals ...string) *node {
	n := &node{k: kEnum, soft: soft, enum: make(map[string]string, len(vals))}
	for _, v := range vals {
		spell, canon, found := strings.Cut(v, "=")
		if !found {
			canon = spell
		}
		n.enum[strings.ToLower(spell)] = canon
	}
	return n
}

func (n *node) softening(canon ...string) *node {
	n.softVals = map[string]bool{}
	for _, c := range canon {
		n.softVals[c] = true
	}
	return n
}

func (n *node) withVariant(selKey, selOn string, by map[string]*node) *node {
	n.selKey, n.selOn, n.sel = selKey, selOn, by
	return n
}

type limit struct {
	lo, hi int64
}

func bnum(lo, hi int64) *node { return &node{k: kInt, lim: &limit{lo, hi}} }

func brange(lo, hi int64) *node { return &node{k: kRange, lim: &limit{lo, hi}} }

func brangeStr(lo, hi int64) *node { return &node{k: kRange, lim: &limit{lo, hi}, strOnly: true} }

func port() *node { return bnum(1, 65535) }

func (n *node) problem() string {
	switch n.k {
	case kObj:
		return ""
	case kArr:
		if n.elem == nil || n.maxN < 1 || n.minN < 0 || n.minN > n.maxN {
			return "an array with no bound"
		}
	case kInt, kRange:
		if n.lim == nil || n.lim.lo > n.lim.hi {
			return "a number with no bound"
		}
	case kEnum:
		if len(n.enum) == 0 {
			return "an enum with no value"
		}
	case kOneOf:
		if len(n.alts) == 0 {
			return "a choice with no alternative"
		}
		for _, a := range n.alts {
			if p := a.problem(); p != "" {
				return p
			}
			if a.k == kObj || a.k == kArr {
				return "a choice of a structure"
			}
		}
	case kBool, kHost, kHostPort, kText, kPath, kHeaders, kUUIDText, kKey32, kKey32URL, kIP, kPrefix, kHTTPHost, kPins, kShortID, kSpiderX, kDialer, kDropped:

	default:
		return "a node of no kind"
	}
	return ""
}
