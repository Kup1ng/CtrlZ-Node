package wire

import (
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

// The decision_ref grammar of a log row (p5-analytics 3.2 item 5). It is text, not
// an id, so the log stays readable and a reference to a rule, a service or a
// filter survives as a plain value. ParseDecisionRef is the only reader and
// FormatDecisionRef its inverse: for every accepted s, FormatDecisionRef of the
// parse equals s, so two spellings of one reference cannot exist in the table.
//
//	""                    no reference
//	rule:<32 lower hex>   a rule id
//	service:<decimal u32> a service wire id
//	filter:<decimal u16>  a filter id
//	exfiltration | default | system | degraded
const (
	decisionRuleHex = 32
	// MaxFilterRefID is the largest filter id a decision_ref carries.
	MaxFilterRefID = 0xFFFF
)

// ParseDecisionRef parses the text form of a decision reference. Anything outside the
// grammar, including upper case hex, a sign, a leading zero or a number past its width, is
// an error.
func ParseDecisionRef(s string) (policy.Ref, error) {
	const w = "decision_ref"
	switch s {
	case "":
		return policy.Ref{Kind: policy.RefNone}, nil
	case "exfiltration":
		return policy.Ref{Kind: policy.RefExfiltration}, nil
	case "default":
		return policy.Ref{Kind: policy.RefDefault}, nil
	case "system":
		return policy.Ref{Kind: policy.RefSystem}, nil
	case "degraded":
		return policy.Ref{Kind: policy.RefDegraded}, nil
	}
	switch {
	case strings.HasPrefix(s, "rule:"):
		h := s[len("rule:"):]
		if len(h) != decisionRuleHex || !lowerHex(h) {
			return policy.Ref{}, bad(reason.BadSection, w, "rule: wants %d lower-case hex digits", decisionRuleHex)
		}
		var r policy.Ref
		r.Kind = policy.RefRule
		if _, err := hex.Decode(r.ID[:], []byte(h)); err != nil {
			return policy.Ref{}, bad(reason.BadSection, w, "rule: not hex")
		}
		return r, nil
	case strings.HasPrefix(s, "service:"):
		n, ok := canonicalUint(s[len("service:"):], 32)
		if !ok {
			return policy.Ref{}, bad(reason.BadSection, w, "service: wants a decimal u32")
		}
		return policy.Ref{Kind: policy.RefService, Wire: uint32(n)}, nil
	case strings.HasPrefix(s, "filter:"):
		n, ok := canonicalUint(s[len("filter:"):], 16)
		if !ok {
			return policy.Ref{}, bad(reason.BadSection, w, "filter: wants a decimal u16")
		}
		return policy.Ref{Kind: policy.RefFilter, Wire: uint32(n)}, nil
	}
	return policy.Ref{}, bad(reason.BadSection, w, "not a decision reference")
}

// FormatDecisionRef is the text of a Ref. A kind the grammar has no form for (and a
// filter id past 16 bits) gives "", the form of no reference, so a caller that
// formats what it did not parse never writes text the parser refuses.
func FormatDecisionRef(r policy.Ref) string {
	switch r.Kind {
	case policy.RefRule:
		return "rule:" + hex.EncodeToString(r.ID[:])
	case policy.RefService:
		return "service:" + strconv.FormatUint(uint64(r.Wire), 10)
	case policy.RefFilter:
		if r.Wire > MaxFilterRefID {
			return ""
		}
		return "filter:" + strconv.FormatUint(uint64(r.Wire), 10)
	case policy.RefExfiltration:
		return "exfiltration"
	case policy.RefDefault:
		return "default"
	case policy.RefSystem:
		return "system"
	case policy.RefDegraded:
		return "degraded"
	}
	return ""
}

func lowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			continue
		}
		return false
	}
	return true
}

// canonicalUint parses a decimal with no sign, no leading zero (but "0") and a value
// that fits in bits bits.
func canonicalUint(s string, bits int) (uint64, bool) {
	if s == "" || len(s) > 10 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, bits)
	return n, err == nil
}
