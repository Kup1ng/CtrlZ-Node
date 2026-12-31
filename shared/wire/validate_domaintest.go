package wire

import (
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

// Limits of the Domain Test messages (p5-analytics 10.2 step 4). D31 numbers.
const (
	// MaxDomainTestResult bounds the encoded DomainTestResult: the hub stores it as jsonb
	// in a row whose CHECK allows 128 KiB of text, and the largest result this bound lets
	// through is under 80 KiB of it.
	MaxDomainTestResult  = 32 << 10
	MaxDomainTestAnswers = 64
	MaxDomainTestTrace   = 64
	MaxDomainTestString  = 256
	// MaxDomainTestFlags is the number of bits of policy.Flags: a flag is named at most once.
	MaxDomainTestFlags = 16
)

// validDomainTestError says whether s is a value of DomainTestResult.error a node may send.
// The hub's own "no_node" and "timeout" never travel on the wire (10.2 step 6).
func validDomainTestError(s string) bool {
	switch s {
	case "endpoint_unknown", "hard_disabled", "busy":
		return true
	}
	return false
}

// ValidateDomainTest checks the hub's order to a node. The browser's address and the
// client label were judged by the route, and the node judges them again because it
// trusts nothing that arrives on a stream: a test runs the whole evaluator on its input.
func ValidateDomainTest(m *hubv1.DomainTest) error {
	const w = "domain_test"
	if m == nil {
		return bad(reason.BadSection, w, "missing")
	}
	if err := lenIs(w, "test_id", m.TestId, 16); err != nil {
		return err
	}
	if err := lenIs(w, "endpoint_id", m.EndpointId, 16); err != nil {
		return err
	}
	if m.ClientLabel != "" && !names.ValidClientLabel(m.ClientLabel) {
		return bad(reason.BadSection, w, "client_label is not a client label")
	}
	n, err := names.FromCanonicalWire(m.QnameWire)
	if err != nil {
		return bad(reason.BadName, w, "qname_wire: %v", err)
	}
	if n.IsRoot() {
		return bad(reason.BadName, w, "qname_wire is the root")
	}
	// The route refuses a wildcard (names.ParseUser), and a test judges one name.
	for i := 0; i < n.Labels(); i++ {
		if l := n.Label(i); len(l) == 1 && l[0] == '*' {
			return bad(reason.BadName, w, "qname_wire has a wildcard label")
		}
	}
	if m.Qtype != 1 && m.Qtype != 28 {
		return bad(reason.BadEnum, w, "qtype %d, want 1 or 28", m.Qtype)
	}
	if len(m.SourceIp) != 0 && !validSourceIP(m.SourceIp) {
		return bad(reason.BadSection, w, "source_ip is not a 4-byte or 16-byte non-mapped address (%d bytes)", len(m.SourceIp))
	}
	return nil
}

// printableASCII reports whether s is at most max bytes of 0x20 to 0x7e. The result
// goes to a page and into jsonb, so nothing outside that is carried.
func printableASCII(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// ValidateDomainTestResult checks a node's answer to a DomainTest. It does not know
// whether the hub asked: the hub keeps the pairs it sent and drops a result with none
// before it gets here (10.2 step 5).
func ValidateDomainTestResult(m *hubv1.DomainTestResult) error {
	const w = "domain_test_result"
	if m == nil {
		return bad(reason.BadSection, w, "missing")
	}
	if n := proto.Size(m); n > MaxDomainTestResult {
		return bad(reason.SizeCap, w, "encoded size %d, at most %d", n, MaxDomainTestResult)
	}
	if err := lenIs(w, "test_id", m.TestId, 16); err != nil {
		return err
	}
	if m.Error != "" && !validDomainTestError(m.Error) {
		return bad(reason.BadEnum, w, "error %q is not one a node sends", m.Error)
	}
	// The proto says a non-empty error means every other field is empty. The page shows an
	// error state or a result, never a mix of the two, so a result that carries both is
	// refused here and does not reach the row.
	if m.Error != "" && (m.Rcode != 0 || m.Rd || m.Ra || m.Ad || m.Cd || len(m.Answers) != 0 ||
		m.Action != 0 || m.Stage != 0 || m.DecisionRef != "" || m.Slot != 0 || m.Location != 0 ||
		len(m.Flags) != 0 || m.TrafficCat != 0 || len(m.Trace) != 0 || m.ConfigSeq != 0 ||
		m.CatalogVersion != 0 || m.LatencyUs != 0) {
		return bad(reason.BadSection, w, "error %q comes with result fields", m.Error)
	}
	if m.Rcode > 0xFFF {
		return bad(reason.BadEnum, w, "rcode %d", m.Rcode)
	}
	if m.Action > commonv1.Action_ACTION_REDIRECT || m.Action < 0 {
		return bad(reason.BadEnum, w, "action %d", m.Action)
	}
	if m.Stage > commonv1.Stage_STAGE_SOFT_DISABLED || m.Stage < 0 {
		return bad(reason.BadEnum, w, "stage %d", m.Stage)
	}
	if m.Slot > 2 || m.Location > 0xFFFF || m.TrafficCat > 0xFFFF {
		return bad(reason.BadEnum, w, "slot %d, location %d or traffic_cat %d out of range", m.Slot, m.Location, m.TrafficCat)
	}
	if !printableASCII(m.DecisionRef, MaxDomainTestString) {
		return bad(reason.BadSection, w, "decision_ref is not printable ASCII of at most %d bytes", MaxDomainTestString)
	}
	if len(m.Answers) > MaxDomainTestAnswers || len(m.Trace) > MaxDomainTestTrace || len(m.Flags) > MaxDomainTestFlags {
		return bad(reason.SizeCap, w, "%d answers, %d trace steps, %d flags", len(m.Answers), len(m.Trace), len(m.Flags))
	}
	var seenFlag map[string]struct{}
	for _, f := range m.Flags {
		if !printableASCII(f, MaxDomainTestString) {
			return bad(reason.BadSection, w, "a flag is not printable ASCII of at most %d bytes", MaxDomainTestString)
		}
		// A flag is a bit of policy.Flags, so naming one twice is not a result the node's
		// own encoder writes.
		if _, dup := seenFlag[f]; dup {
			return bad(reason.BadSection, w, "a flag is named twice")
		}
		if seenFlag == nil {
			seenFlag = make(map[string]struct{}, len(m.Flags))
		}
		seenFlag[f] = struct{}{}
	}
	for _, a := range m.Answers {
		if a == nil || !printableASCII(a.Type, MaxDomainTestString) || !printableASCII(a.Data, MaxDomainTestString) {
			return bad(reason.BadSection, w, "an answer is empty or not printable ASCII of at most %d bytes", MaxDomainTestString)
		}
	}
	for _, s := range m.Trace {
		if s == nil || !printableASCII(s.Detail, MaxDomainTestString) {
			return bad(reason.BadSection, w, "a trace step is empty or its detail is not printable ASCII of at most %d bytes", MaxDomainTestString)
		}
		if s.Level > 0xFF || s.Slot > 2 || s.Stage > commonv1.Stage_STAGE_SOFT_DISABLED || s.Stage < 0 {
			return bad(reason.BadEnum, w, "a trace step has level %d, slot %d or stage %d out of range", s.Level, s.Slot, s.Stage)
		}
	}
	return nil
}
