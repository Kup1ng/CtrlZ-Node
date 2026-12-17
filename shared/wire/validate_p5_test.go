package wire

import (
	"strings"
	"testing"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/policy"
)

// ParseDecisionRef and FormatDecisionRef are inverses over everything the grammar accepts, and
// the parser refuses every second spelling.
func TestDecisionRefRoundTrip(t *testing.T) {
	for _, s := range []string{
		"", "default", "system", "exfiltration", "degraded",
		"rule:" + strings.Repeat("0", 32), "rule:0123456789abcdef0123456789abcdef",
		"service:0", "service:7", "service:4294967295", "filter:0", "filter:65535",
	} {
		r, err := ParseDecisionRef(s)
		if err != nil {
			t.Errorf("%q: %v", s, err)
			continue
		}
		if got := FormatDecisionRef(r); got != s {
			t.Errorf("%q parses and formats as %q", s, got)
		}
	}
	for _, s := range []string{
		" ", "Default", "defaults", "rule:", "rule:abc", "rule:" + strings.Repeat("A", 32), "rule:" + strings.Repeat("g", 32),
		"rule:" + strings.Repeat("a", 33), "service:", "service:-1", "service:+1", "service:01", "service:1.0", "service: 1",
		"service:4294967296", "service:99999999999", "filter:65536", "filter:00", "filter:0x1", "filter:", "unknown:1", "rule", "service", "\x00",
		"degraded ", "system\n",
	} {
		if _, err := ParseDecisionRef(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	// A kind with no text form formats as none, and a filter past 16 bits does too, so what a node
	// formats is always what the hub parses.
	for _, r := range []policy.Ref{{Kind: policy.RefKind(99)}, {Kind: policy.RefFilter, Wire: 70000}} {
		if got := FormatDecisionRef(r); got != "" {
			t.Errorf("%+v formats as %q", r, got)
		}
	}
	// Every kind the policy package defines has a form, so a kind added there fails here.
	for k := policy.RefNone; k <= policy.RefDegraded; k++ {
		r := policy.Ref{Kind: k}
		if k == policy.RefNone {
			continue
		}
		s := FormatDecisionRef(r)
		back, err := ParseDecisionRef(s)
		if err != nil || back.Kind != k {
			t.Errorf("kind %d: %q parses as %+v, %v", k, s, back, err)
		}
	}
}

func FuzzParseDecisionRef(f *testing.F) {
	for _, s := range []string{"", "default", "rule:" + strings.Repeat("a", 32), "service:1", "filter:2", "x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseDecisionRef(s)
		if err == nil && FormatDecisionRef(r) != s {
			t.Fatalf("%q parses to %+v and formats as %q", s, r, FormatDecisionRef(r))
		}
	})
}

func TestValidateStackIDs(t *testing.T) {
	h := make([]byte, 32)
	id := make([]byte, 16)
	good := func(mut func(*policyv1.StackRecord)) *policyv1.StackRecord {
		s := &policyv1.StackRecord{Profile1Hash: h, Profile2Hash: h, Profile1Id: id, Profile2Id: id}
		if mut != nil {
			mut(s)
		}
		return s
	}
	for name, s := range map[string]*policyv1.StackRecord{
		"both ids":                            good(nil),
		"no ids (a record written before P5)": good(func(s *policyv1.StackRecord) { s.Profile1Id, s.Profile2Id = nil, nil }),
		"one profile with its id":             good(func(s *policyv1.StackRecord) { s.Profile2Hash, s.Profile2Id = nil, nil }),
		"the second id missing":               good(func(s *policyv1.StackRecord) { s.Profile2Id = nil }),
	} {
		if err := ValidateStack(s); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, s := range map[string]*policyv1.StackRecord{
		"profile1_id of 15 bytes":             good(func(s *policyv1.StackRecord) { s.Profile1Id = make([]byte, 15) }),
		"profile1_id of 17 bytes":             good(func(s *policyv1.StackRecord) { s.Profile1Id = make([]byte, 17) }),
		"profile2_id of 8 bytes":              good(func(s *policyv1.StackRecord) { s.Profile2Id = make([]byte, 8) }),
		"profile2_id of 32 bytes":             good(func(s *policyv1.StackRecord) { s.Profile2Id = make([]byte, 32) }),
		"profile2_id beside no profile2_hash": good(func(s *policyv1.StackRecord) { s.Profile2Hash = nil }),
	} {
		if ValidateStack(s) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestHeartbeatSpoolAndFreeBindFault(t *testing.T) {
	if hubv1.NodeFault_NODE_FAULT_FREE_BIND_FAILED != 10 {
		t.Errorf("free_bind_failed is %d: 5 is P4b's, 6 to 9 are P6's (p6-ops 7.4)", hubv1.NodeFault_NODE_FAULT_FREE_BIND_FAILED)
	}
	h := goodHeartbeat()
	h.Faults = []hubv1.NodeFault{hubv1.NodeFault_NODE_FAULT_FREE_BIND_FAILED, hubv1.NodeFault_NODE_FAULT_XRAY_STUCK}
	h.SpoolBytes, h.SpoolDroppedRows = MaxSpoolReport, MaxSpoolReport
	if err := ValidateHeartbeat(h); err != nil {
		t.Fatalf("the new fault and the spool report: %v", err)
	}
	// The value twice is refused like any other. 6 to 9 are P6's and are defined now (validate_p6_test.go).
	h.Faults = []hubv1.NodeFault{hubv1.NodeFault_NODE_FAULT_FREE_BIND_FAILED, hubv1.NodeFault_NODE_FAULT_FREE_BIND_FAILED}
	if ValidateHeartbeat(h) == nil {
		t.Error("free_bind_failed twice accepted")
	}
	// A value no shared defines yet is kept (G-XG-32), and a negative one is still no fault.
	for _, f := range []hubv1.NodeFault{11, 1 << 20} {
		h := goodHeartbeat()
		h.Faults = []hubv1.NodeFault{f}
		if err := ValidateHeartbeat(h); err != nil {
			t.Errorf("unknown fault %d: %v", f, err)
		}
	}
	h = goodHeartbeat()
	h.Faults = []hubv1.NodeFault{-1}
	if ValidateHeartbeat(h) == nil {
		t.Error("fault -1 accepted")
	}
	for name, mut := range map[string]func(*hubv1.Heartbeat){
		"spool_bytes past 2^53":        func(h *hubv1.Heartbeat) { h.SpoolBytes = MaxSpoolReport + 1 },
		"spool_dropped_rows past 2^53": func(h *hubv1.Heartbeat) { h.SpoolDroppedRows = MaxSpoolReport + 1 },
		"spool_bytes of 2^64-1":        func(h *hubv1.Heartbeat) { h.SpoolBytes = 1<<64 - 1 },
	} {
		h := goodHeartbeat()
		mut(h)
		if ValidateHeartbeat(h) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func goodDomainTest() *hubv1.DomainTest {
	return &hubv1.DomainTest{TestId: id16(1), EndpointId: id16(2), ClientLabel: "kid-tv", QnameWire: wireOf("a.example"), Qtype: 1, SourceIp: []byte{5, 160, 0, 1}}
}

func id16(b byte) []byte { return []byte(strings.Repeat(string([]byte{b}), 16)) }

func TestValidateDomainTest(t *testing.T) {
	if err := ValidateDomainTest(goodDomainTest()); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*hubv1.DomainTest){
		"no client":      func(m *hubv1.DomainTest) { m.ClientLabel = "" },
		"no source":      func(m *hubv1.DomainTest) { m.SourceIp = nil },
		"AAAA":           func(m *hubv1.DomainTest) { m.Qtype = 28 },
		"an IPv6 source": func(m *hubv1.DomainTest) { m.SourceIp = make([]byte, 16); m.SourceIp[0] = 0x20 },
	} {
		m := goodDomainTest()
		mut(m)
		if err := ValidateDomainTest(m); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, mut := range map[string]func(*hubv1.DomainTest){
		"test_id of 15":           func(m *hubv1.DomainTest) { m.TestId = make([]byte, 15) },
		"endpoint_id of 17":       func(m *hubv1.DomainTest) { m.EndpointId = make([]byte, 17) },
		"a label that is not one": func(m *hubv1.DomainTest) { m.ClientLabel = "Kid TV" },
		"no name":                 func(m *hubv1.DomainTest) { m.QnameWire = nil },
		"the root":                func(m *hubv1.DomainTest) { m.QnameWire = []byte{0} },
		"an unrooted name":        func(m *hubv1.DomainTest) { m.QnameWire = []byte{1, 'a'} },
		"a wildcard name":         func(m *hubv1.DomainTest) { m.QnameWire = []byte{1, '*', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0} },
		"qtype 15 (MX)":           func(m *hubv1.DomainTest) { m.Qtype = 15 },
		"qtype 0":                 func(m *hubv1.DomainTest) { m.Qtype = 0 },
		"a source of 5 bytes":     func(m *hubv1.DomainTest) { m.SourceIp = []byte{1, 2, 3, 4, 5} },
		"a mapped source":         func(m *hubv1.DomainTest) { m.SourceIp = append(append(make([]byte, 10), 0xff, 0xff), 5, 160, 0, 1) },
	} {
		m := goodDomainTest()
		mut(m)
		if ValidateDomainTest(m) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if ValidateDomainTest(nil) == nil {
		t.Error("nil accepted")
	}
}

func goodResult() *hubv1.DomainTestResult {
	return &hubv1.DomainTestResult{
		TestId: id16(1), Rcode: 0, Rd: true, Ra: true,
		Answers: []*hubv1.DomainTestAnswer{{Type: "A", Ttl: 60, Data: "93.184.216.34"}},
		Action:  commonv1.Action_ACTION_BLOCK, Stage: commonv1.Stage_STAGE_RULE, DecisionRef: "default", Slot: 1, Location: 3,
		Flags: []string{"via_cname"}, TrafficCat: 12,
		Trace:     []*hubv1.DomainTestTrace{{Level: 1, Stage: commonv1.Stage_STAGE_RULE, Slot: 1, Hit: true, Detail: "rule hit"}},
		ConfigSeq: 9, CatalogVersion: 4, LatencyUs: 1500,
	}
}

// errorOnly is the one result a node sends with an error: the test id and the error.
func errorOnly(m *hubv1.DomainTestResult, e string) {
	id := m.TestId
	m.Reset()
	m.TestId, m.Error = id, e
}

func TestValidateDomainTestResult(t *testing.T) {
	if err := ValidateDomainTestResult(goodResult()); err != nil {
		t.Fatal(err)
	}
	str := func(n int) string { return strings.Repeat("a", n) }
	for name, mut := range map[string]func(*hubv1.DomainTestResult){
		"an error endpoint_unknown": func(m *hubv1.DomainTestResult) { errorOnly(m, "endpoint_unknown") },
		"an error hard_disabled":    func(m *hubv1.DomainTestResult) { errorOnly(m, "hard_disabled") },
		"an error busy":             func(m *hubv1.DomainTestResult) { errorOnly(m, "busy") },
		"64 answers":                func(m *hubv1.DomainTestResult) { m.Answers = repeatAnswers(64, "A", "1.2.3.4") },
		"64 trace steps":            func(m *hubv1.DomainTestResult) { m.Trace = repeatTrace(64, "x") },
		"strings of exactly 256": func(m *hubv1.DomainTestResult) {
			m.DecisionRef = str(256)
			m.Trace[0].Detail = str(256)
			m.Answers[0].Data = str(256)
			m.Flags = []string{str(256)}
		},
		"rcode 4095":                func(m *hubv1.DomainTestResult) { m.Rcode = 4095 },
		"slot 2":                    func(m *hubv1.DomainTestResult) { m.Slot = 2 },
		"a result with no decision": func(m *hubv1.DomainTestResult) { m.Action, m.Stage, m.DecisionRef = 0, 0, "" },
	} {
		m := goodResult()
		mut(m)
		if err := ValidateDomainTestResult(m); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, mut := range map[string]func(*hubv1.DomainTestResult){
		"test_id of 15":      func(m *hubv1.DomainTestResult) { m.TestId = make([]byte, 15) },
		"a flag named twice": func(m *hubv1.DomainTestResult) { m.Flags = []string{"via_cname", "via_cname"} },
		// An error means every other field is empty (the proto comment): each one that a node
		// could leave set is refused with an error beside it.
		"an error with the whole result": func(m *hubv1.DomainTestResult) { m.Error = "busy" },
		"an error with rcode":            func(m *hubv1.DomainTestResult) { errorOnly(m, "busy"); m.Rcode = 2 },
		"an error with ra":               func(m *hubv1.DomainTestResult) { errorOnly(m, "busy"); m.Ra = true },
		"an error with an answer": func(m *hubv1.DomainTestResult) {
			errorOnly(m, "busy")
			m.Answers = repeatAnswers(1, "A", "1.2.3.4")
		},
		"an error with an action":          func(m *hubv1.DomainTestResult) { errorOnly(m, "hard_disabled"); m.Action = 1 },
		"an error with a stage":            func(m *hubv1.DomainTestResult) { errorOnly(m, "hard_disabled"); m.Stage = 1 },
		"an error with a decision_ref":     func(m *hubv1.DomainTestResult) { errorOnly(m, "busy"); m.DecisionRef = "default" },
		"an error with a flag":             func(m *hubv1.DomainTestResult) { errorOnly(m, "busy"); m.Flags = []string{"x"} },
		"an error with a trace":            func(m *hubv1.DomainTestResult) { errorOnly(m, "busy"); m.Trace = repeatTrace(1, "x") },
		"an error with config_seq":         func(m *hubv1.DomainTestResult) { errorOnly(m, "busy"); m.ConfigSeq = 1 },
		"an error with catalog_version":    func(m *hubv1.DomainTestResult) { errorOnly(m, "busy"); m.CatalogVersion = 1 },
		"an error with latency":            func(m *hubv1.DomainTestResult) { errorOnly(m, "busy"); m.LatencyUs = 1 },
		"an error with a location":         func(m *hubv1.DomainTestResult) { errorOnly(m, "busy"); m.Location = 1 },
		"an error with a slot":             func(m *hubv1.DomainTestResult) { errorOnly(m, "busy"); m.Slot = 1 },
		"an error with a traffic_cat":      func(m *hubv1.DomainTestResult) { errorOnly(m, "busy"); m.TrafficCat = 1 },
		"an error no_node (the hub's own)": func(m *hubv1.DomainTestResult) { m.Error = "no_node" },
		"an error timeout":                 func(m *hubv1.DomainTestResult) { m.Error = "timeout" },
		"an error of free text":            func(m *hubv1.DomainTestResult) { m.Error = "something broke" },
		"65 answers":                       func(m *hubv1.DomainTestResult) { m.Answers = repeatAnswers(65, "A", "1.2.3.4") },
		"65 trace steps":                   func(m *hubv1.DomainTestResult) { m.Trace = repeatTrace(65, "x") },
		"17 flags":                         func(m *hubv1.DomainTestResult) { m.Flags = make([]string, 17) },
		"a decision_ref of 257":            func(m *hubv1.DomainTestResult) { m.DecisionRef = str(257) },
		"a detail of 257":                  func(m *hubv1.DomainTestResult) { m.Trace[0].Detail = str(257) },
		"an answer data of 257":            func(m *hubv1.DomainTestResult) { m.Answers[0].Data = str(257) },
		"an answer type of 257":            func(m *hubv1.DomainTestResult) { m.Answers[0].Type = str(257) },
		"a flag of 257":                    func(m *hubv1.DomainTestResult) { m.Flags = []string{str(257)} },
		"a control byte":                   func(m *hubv1.DomainTestResult) { m.Answers[0].Data = "a\x00b" },
		"a DEL byte":                       func(m *hubv1.DomainTestResult) { m.Trace[0].Detail = "a\x7f" },
		"a newline":                        func(m *hubv1.DomainTestResult) { m.DecisionRef = "a\nb" },
		"non-ASCII text":                   func(m *hubv1.DomainTestResult) { m.Answers[0].Data = "caf\u00e9" },
		"a nil answer":                     func(m *hubv1.DomainTestResult) { m.Answers = append(m.Answers, nil) },
		"a nil trace step":                 func(m *hubv1.DomainTestResult) { m.Trace = append(m.Trace, nil) },
		"rcode 4096":                       func(m *hubv1.DomainTestResult) { m.Rcode = 4096 },
		"action 4":                         func(m *hubv1.DomainTestResult) { m.Action = 4 },
		"stage 8":                          func(m *hubv1.DomainTestResult) { m.Stage = 8 },
		"slot 3":                           func(m *hubv1.DomainTestResult) { m.Slot = 3 },
		"location 65536":                   func(m *hubv1.DomainTestResult) { m.Location = 0x10000 },
		"traffic_cat 65536":                func(m *hubv1.DomainTestResult) { m.TrafficCat = 0x10000 },
		"a trace level of 256":             func(m *hubv1.DomainTestResult) { m.Trace[0].Level = 256 },
		"a trace slot of 3":                func(m *hubv1.DomainTestResult) { m.Trace[0].Slot = 3 },
		"a trace stage of 8":               func(m *hubv1.DomainTestResult) { m.Trace[0].Stage = 8 },
		// 64 answers of 256 + 256 bytes encode to more than 32 KiB.
		"an encoded result over 32 KiB": func(m *hubv1.DomainTestResult) {
			m.Answers = repeatAnswers(64, str(256), str(256))
			m.Trace = repeatTrace(64, str(256))
		},
	} {
		m := goodResult()
		mut(m)
		if ValidateDomainTestResult(m) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if ValidateDomainTestResult(nil) == nil {
		t.Error("nil accepted")
	}
	// The member of NodeMessage reaches the validator.
	nm := &hubv1.NodeMessage{Body: &hubv1.NodeMessage_DomainTestResult{DomainTestResult: goodResult()}}
	if err := ValidateNodeMessage(nm, telNow); err != nil {
		t.Errorf("through the door: %v", err)
	}
	bad := goodResult()
	bad.TestId = nil
	if ValidateNodeMessage(&hubv1.NodeMessage{Body: &hubv1.NodeMessage_DomainTestResult{DomainTestResult: bad}}, telNow) == nil {
		t.Error("a bad result passed through the door")
	}
}

func repeatAnswers(n int, typ, data string) []*hubv1.DomainTestAnswer {
	out := make([]*hubv1.DomainTestAnswer, n)
	for i := range out {
		out[i] = &hubv1.DomainTestAnswer{Type: typ, Ttl: 1, Data: data}
	}
	return out
}

func repeatTrace(n int, detail string) []*hubv1.DomainTestTrace {
	out := make([]*hubv1.DomainTestTrace, n)
	for i := range out {
		out[i] = &hubv1.DomainTestTrace{Level: 1, Detail: detail}
	}
	return out
}
