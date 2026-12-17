package vectors

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/spool"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// The P5 groups (p5-analytics 11.3): decision-ref (a text group, in textgroup.go's op list),
// counters-validate, stack-validate, domain-test-validate and spool-seal, and new cases of
// telemetry-validate. Each case is a plain description of the message it judges, so the
// vector file stays readable; the shared runner and the node's harness run the same file.

// ---- helpers -----------------------------------------------------------------------

// namedID is the 16 bytes of a named id, nothing for "", or zeros of a given length when
// the case needs a wrong width.
func namedID(name string, zeros int) []byte {
	switch {
	case zeros > 0:
		return make([]byte, zeros)
	case name == "":
		return nil
	}
	return vecID(name)
}

func actionEnum(s string) (commonv1.Action, error) {
	if s == "" {
		return commonv1.Action_ACTION_UNSPECIFIED, nil
	}
	if n, err := strconv.Atoi(s); err == nil {
		return commonv1.Action(n), nil
	}
	v, ok := commonv1.Action_value["ACTION_"+strings.ToUpper(s)]
	if !ok {
		return 0, fmt.Errorf("action %q", s)
	}
	return commonv1.Action(v), nil
}

// wireNameOfLen is a name of exactly n wire bytes (3 to 255) of labels of 'a'.
func wireNameOfLen(n int) []byte {
	var out []byte
	rest := n - 1 // the root byte
	for rest > 0 {
		l := rest - 1
		if l > 63 {
			l = 63
		}
		// A label needs a length byte and a letter, so never leave a single byte.
		if rest-(l+1) == 1 {
			l--
		}
		out = append(out, byte(l))
		out = append(out, bytes.Repeat([]byte{'a'}, l)...)
		rest -= l + 1
	}
	return append(out, 0)
}

func repeatStr(s string, n int) string {
	if n <= 0 {
		return s
	}
	return strings.Repeat("a", n)
}

// ---- counters-validate ---------------------------------------------------------------

// CountersValidateCase: op batch (wire.ValidateCountersBatch) or rows
// (wire.ValidateCounterRows). Times are seconds relative to telemetryNow.
type CountersValidateCase struct {
	ID     string          `json:"id"`
	Why    string          `json:"why"`
	Op     string          `json:"op"`
	Input  json.RawMessage `json:"input"`
	Expect WireExpect      `json:"expect"`
}

// CountersBatchInput describes the envelope: free is the number of valid free items, sealed
// the bytes of the sealed field, key the bytes of ephemeral_pub.
type CountersBatchInput struct {
	Free   int    `json:"free"`
	Sealed int    `json:"sealed"`
	Lost   bool   `json:"lost"`
	Key    int    `json:"key"`
	Window uint32 `json:"window"`
	Bucket int64  `json:"bucket"`
}

type CounterRowsInput struct {
	Window     uint32             `json:"window"`
	Counters   []counterItemJSON  `json:"counters"`
	Categories []categoryItemJSON `json:"categories"`
	Fill       int                `json:"fill"`  // this many extra valid counters, each with its own endpoint id and a count of 1
	Twice      bool               `json:"twice"` // every counter is listed a second time
}

// The JSON field names, lower case, kept apart from the Go names above.
type counterItemJSON struct {
	Ep        string `json:"ep"`
	EpLen     int    `json:"ep_len"`
	Client    string `json:"client"`
	ClientLen int    `json:"client_len"`
	P1        string `json:"p1"`
	P1Len     int    `json:"p1_len"`
	P2        string `json:"p2"`
	P2Len     int    `json:"p2_len"`
	Protocol  string `json:"protocol"`
	Action    string `json:"action"`
	Refusal   int32  `json:"refusal"`
	Count     string `json:"count"`
}

type categoryItemJSON struct {
	Ep         string `json:"ep"`
	EpLen      int    `json:"ep_len"`
	P1         string `json:"p1"`
	P1Len      int    `json:"p1_len"`
	P2         string `json:"p2"`
	Action     string `json:"action"`
	TrafficCat uint32 `json:"traffic_cat"`
	Count      string `json:"count"`
}

func (in *CountersBatchInput) batch() *telemetryv1.CountersBatch {
	b := &telemetryv1.CountersBatch{BatchId: 1, BucketStart: telemetryNow + in.Bucket, Window: in.Window, Lost: in.Lost}
	if in.Key > 0 {
		b.EphemeralPub = make([]byte, in.Key)
	}
	if in.Sealed > 0 {
		b.Sealed = make([]byte, in.Sealed)
	}
	for i := 0; i < in.Free; i++ {
		b.Free = append(b.Free, &telemetryv1.FreeCounter{Protocol: commonv1.Protocol_PROTOCOL_UDP, Outcome: telemetryv1.FreeOutcome(1 + i%14), Rcode: uint32(i / 14), Count: 1})
	}
	return b
}

func parseCount(s string) (uint64, error) {
	if s == "" {
		return 0, nil
	}
	return strconv.ParseUint(s, 10, 64)
}

func (in *CounterRowsInput) rows() (*telemetryv1.CounterRows, error) {
	r := &telemetryv1.CounterRows{}
	for _, c := range in.Counters {
		p := commonv1.Protocol_PROTOCOL_UNSPECIFIED
		if c.Protocol != "" {
			var err error
			if p, err = protocolEnum(c.Protocol); err != nil {
				return nil, err
			}
		}
		a, err := actionEnum(c.Action)
		if err != nil {
			return nil, err
		}
		n, err := parseCount(c.Count)
		if err != nil {
			return nil, err
		}
		it := &telemetryv1.Counter{EndpointId: namedID(c.Ep, c.EpLen), ClientId: namedID(c.Client, c.ClientLen), ProfileId: namedID(c.P1, c.P1Len),
			Profile2Id: namedID(c.P2, c.P2Len), Protocol: p, Action: a, Refusal: telemetryv1.RefusalReason(c.Refusal), Count: n}
		r.Counters = append(r.Counters, it)
	}
	if in.Twice {
		r.Counters = append(r.Counters, r.Counters...)
	}
	for _, c := range in.Categories {
		a, err := actionEnum(c.Action)
		if err != nil {
			return nil, err
		}
		n, err := parseCount(c.Count)
		if err != nil {
			return nil, err
		}
		r.Categories = append(r.Categories, &telemetryv1.CategoryCounter{EndpointId: namedID(c.Ep, c.EpLen), ProfileId: namedID(c.P1, c.P1Len),
			Profile2Id: namedID(c.P2, 0), Action: a, TrafficCat: c.TrafficCat, Count: n})
	}
	for i := 0; i < in.Fill; i++ {
		id := make([]byte, 16)
		id[0], id[1], id[2] = byte(i>>16), byte(i>>8), byte(i)
		r.Counters = append(r.Counters, &telemetryv1.Counter{EndpointId: id, Protocol: commonv1.Protocol_PROTOCOL_UDP, Action: commonv1.Action_ACTION_BLOCK, Count: 1})
	}
	return r, nil
}

func runCountersValidateGroup(t *testing.T, g *GroupFile) {
	var cases []CountersValidateCase
	if err := decodeStrict(g.Cases, &cases); err != nil {
		t.Fatalf("%s: %v", g.Group, err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			if msg := runCountersValidate(&c); msg != "" {
				t.Errorf("%s: %s\n  case: %s", c.ID, msg, c.Why)
			}
		})
	}
}

func runCountersValidate(c *CountersValidateCase) string {
	switch c.Op {
	case "batch":
		var in CountersBatchInput
		if err := decodeStrict(c.Input, &in); err != nil {
			return "input: " + err.Error()
		}
		return wireVerdict(c.Expect, wire.ValidateCountersBatch(in.batch(), telemetryNow))
	case "rows":
		var in CounterRowsInput
		if err := decodeStrict(c.Input, &in); err != nil {
			return "input: " + err.Error()
		}
		r, err := in.rows()
		if err != nil {
			return "input: " + err.Error()
		}
		return wireVerdict(c.Expect, wire.ValidateCounterRows(r, in.Window))
	}
	return "unknown vector op " + strconv.Quote(c.Op)
}

// ---- stack-validate ----------------------------------------------------------------

// StackValidateCase: wire.ValidateStack on a record built from the byte lengths of its
// hashes and ids.
type StackValidateCase struct {
	ID     string     `json:"id"`
	Why    string     `json:"why"`
	Input  StackInput `json:"input"`
	Expect WireExpect `json:"expect"`
}

type StackInput struct {
	Hash1 int `json:"hash1"`
	Hash2 int `json:"hash2"`
	ID1   int `json:"id1"`
	ID2   int `json:"id2"`
}

func runStackValidateGroup(t *testing.T, g *GroupFile) {
	var cases []StackValidateCase
	if err := decodeStrict(g.Cases, &cases); err != nil {
		t.Fatalf("%s: %v", g.Group, err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			s := &policyv1.StackRecord{}
			for _, f := range []struct {
				dst *[]byte
				n   int
			}{{&s.Profile1Hash, c.Input.Hash1}, {&s.Profile2Hash, c.Input.Hash2}, {&s.Profile1Id, c.Input.ID1}, {&s.Profile2Id, c.Input.ID2}} {
				if f.n > 0 {
					*f.dst = make([]byte, f.n)
				}
			}
			if msg := wireVerdict(c.Expect, wire.ValidateStack(s)); msg != "" {
				t.Errorf("%s: %s\n  case: %s", c.ID, msg, c.Why)
			}
		})
	}
}

// ---- domain-test-validate ----------------------------------------------------------

// DomainTestValidateCase: op test (wire.ValidateDomainTest) or result
// (wire.ValidateDomainTestResult).
type DomainTestValidateCase struct {
	ID     string          `json:"id"`
	Why    string          `json:"why"`
	Op     string          `json:"op"`
	Input  json.RawMessage `json:"input"`
	Expect WireExpect      `json:"expect"`
}

// DomainTestInput: ids by byte length (default 16, -1 for none), the name as text or hex.
type DomainTestInput struct {
	TestIDLen   *int   `json:"test_id_len"`
	EndpointLen *int   `json:"endpoint_len"`
	Client      string `json:"client"`
	Qname       string `json:"qname"`
	QnameHex    string `json:"qname_hex"`
	Qtype       uint32 `json:"qtype"`
	SourceHex   string `json:"source_hex"`
}

func lenOr(p *int, def int) []byte {
	n := def
	if p != nil {
		n = *p
	}
	if n <= 0 {
		return nil
	}
	return make([]byte, n)
}

// DomainResultInput: every string that a case lengthens is given by its length, 'a' repeated.
type DomainResultInput struct {
	TestIDLen      *int   `json:"test_id_len"`
	Error          string `json:"error"`
	Rcode          uint32 `json:"rcode"`
	Action         int32  `json:"action"`
	Stage          int32  `json:"stage"`
	Slot           uint32 `json:"slot"`
	Location       uint32 `json:"location"`
	TrafficCat     uint32 `json:"traffic_cat"`
	DecisionRef    string `json:"decision_ref"`
	DecisionRefLen int    `json:"decision_ref_len"`
	Answers        int    `json:"answers"`
	AnswerType     string `json:"answer_type"`
	AnswerData     string `json:"answer_data"`
	AnswerDataLen  int    `json:"answer_data_len"`
	Trace          int    `json:"trace"`
	Detail         string `json:"detail"`
	DetailLen      int    `json:"detail_len"`
	TraceLevel     uint32 `json:"trace_level"`
	TraceSlot      uint32 `json:"trace_slot"`
	TraceStage     int32  `json:"trace_stage"`
	Flags          int    `json:"flags"`
	FlagLen        int    `json:"flag_len"`
	NilAnswer      bool   `json:"nil_answer"`
	NilTrace       bool   `json:"nil_trace"`
	Rd             bool   `json:"rd"`
	Ra             bool   `json:"ra"`
	Ad             bool   `json:"ad"`
	Cd             bool   `json:"cd"`
	ConfigSeq      uint64 `json:"config_seq"`
	CatalogVersion uint64 `json:"catalog_version"`
	LatencyUs      uint32 `json:"latency_us"`
	DupFlag        bool   `json:"dup_flag"`
}

func (in *DomainResultInput) result() *hubv1.DomainTestResult {
	r := &hubv1.DomainTestResult{TestId: lenOr(in.TestIDLen, 16), Error: in.Error, Rcode: in.Rcode, Action: commonv1.Action(in.Action),
		Stage: commonv1.Stage(in.Stage), Slot: in.Slot, Location: in.Location, TrafficCat: in.TrafficCat,
		DecisionRef: repeatStr(in.DecisionRef, in.DecisionRefLen)}
	typ := in.AnswerType
	if typ == "" {
		typ = "A"
	}
	for i := 0; i < in.Answers; i++ {
		r.Answers = append(r.Answers, &hubv1.DomainTestAnswer{Type: typ, Ttl: 60, Data: repeatStr(in.AnswerData, in.AnswerDataLen)})
	}
	if in.NilAnswer {
		r.Answers = append(r.Answers, nil)
	}
	for i := 0; i < in.Trace; i++ {
		r.Trace = append(r.Trace, &hubv1.DomainTestTrace{Level: in.TraceLevel, Stage: commonv1.Stage(in.TraceStage), Slot: in.TraceSlot, Detail: repeatStr(in.Detail, in.DetailLen)})
	}
	if in.NilTrace {
		r.Trace = append(r.Trace, nil)
	}
	// Flags are distinct, as the validator requires: "flag0", "flag1", ... or, with flag_len,
	// one flag of that length.
	for i := 0; i < in.Flags; i++ {
		f := "flag" + strconv.Itoa(i)
		if in.FlagLen > 0 {
			f = repeatStr("", in.FlagLen)
		}
		r.Flags = append(r.Flags, f)
	}
	if in.DupFlag && len(r.Flags) > 0 {
		r.Flags = append(r.Flags, r.Flags[0])
	}
	r.Rd, r.Ra, r.Ad, r.Cd = in.Rd, in.Ra, in.Ad, in.Cd
	r.ConfigSeq, r.CatalogVersion, r.LatencyUs = in.ConfigSeq, in.CatalogVersion, in.LatencyUs
	return r
}

func runDomainTestValidateGroup(t *testing.T, g *GroupFile) {
	var cases []DomainTestValidateCase
	if err := decodeStrict(g.Cases, &cases); err != nil {
		t.Fatalf("%s: %v", g.Group, err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			if msg := runDomainTestValidate(&c); msg != "" {
				t.Errorf("%s: %s\n  case: %s", c.ID, msg, c.Why)
			}
		})
	}
}

func runDomainTestValidate(c *DomainTestValidateCase) string {
	switch c.Op {
	case "test":
		var in DomainTestInput
		if err := decodeStrict(c.Input, &in); err != nil {
			return "input: " + err.Error()
		}
		m := &hubv1.DomainTest{TestId: lenOr(in.TestIDLen, 16), EndpointId: lenOr(in.EndpointLen, 16), ClientLabel: in.Client, Qtype: in.Qtype}
		switch {
		case in.QnameHex != "":
			b, err := hex.DecodeString(in.QnameHex)
			if err != nil {
				return "input: " + err.Error()
			}
			m.QnameWire = b
		case in.Qname != "":
			n, err := names.FromString(in.Qname)
			if err != nil {
				return "input: " + err.Error()
			}
			m.QnameWire = n.Wire()
		}
		if in.SourceHex != "" {
			b, err := hex.DecodeString(in.SourceHex)
			if err != nil {
				return "input: " + err.Error()
			}
			m.SourceIp = b
		}
		return wireVerdict(c.Expect, wire.ValidateDomainTest(m))
	case "result":
		var in DomainResultInput
		if err := decodeStrict(c.Input, &in); err != nil {
			return "input: " + err.Error()
		}
		return wireVerdict(c.Expect, wire.ValidateDomainTestResult(in.result()))
	}
	return "unknown vector op " + strconv.Quote(c.Op)
}

// ---- new ops of telemetry-validate ---------------------------------------------------

// LogBatchInput: wire.ValidateLogBatch on a batch of the given field sizes.
type LogBatchInput struct {
	Count  uint32 `json:"count"`
	Key    int    `json:"key"`
	Nonce  int    `json:"nonce"`
	Sealed int    `json:"sealed"`
}

// LogRowInput: wire.ValidateLogRow on a valid row with the listed fields changed.
type LogRowInput struct {
	DecisionRef string `json:"decision_ref"`
	TrafficCat  uint32 `json:"traffic_cat"`
	// Chain lists the wire length of each name of cname_chain.
	Chain []int `json:"chain"`
}

// HeartbeatInput: wire.ValidateHeartbeat on a minimal Heartbeat with faults and the spool report.
type HeartbeatInput struct {
	Faults           []int32 `json:"faults"`
	SpoolBytes       string  `json:"spool_bytes"`
	SpoolDroppedRows string  `json:"spool_dropped_rows"`
	// Locations is the number of distinct locations the Heartbeat reports (G-PG1-21).
	Locations int `json:"locations"`
	// Upgrade is the xray_upgrade of the Heartbeat; nil leaves it out (G-PG1-19).
	Upgrade *UpgradeInput `json:"upgrade"`
	// NodeUpgrade is the node_upgrade of the Heartbeat; nil leaves it out (P7 C2). ErrorLen, when above 0, makes the error that many letters a.
	NodeUpgrade *NodeUpgradeInput `json:"node_upgrade"`
}

// UpgradeInput is a Heartbeat's XrayUpgradeState.
type UpgradeInput struct {
	Version string `json:"version"`
	Ok      bool   `json:"ok"`
	Blocked bool   `json:"blocked"`
}

// AckInput: wire.ValidateAck.
type AckInput struct {
	Durable bool  `json:"durable"`
	Refused int32 `json:"refused"`
}

func runTelemetryP5(c *TelemetryValidateCase) (string, bool) {
	switch c.Op {
	case "log_batch":
		var in LogBatchInput
		if err := decodeStrict(c.Input, &in); err != nil {
			return "input: " + err.Error(), true
		}
		b := &telemetryv1.LogBatch{BatchId: 1, Count: in.Count, EphemeralPub: make([]byte, in.Key), Nonce: make([]byte, in.Nonce), Sealed: make([]byte, in.Sealed)}
		return wireVerdict(c.Expect, wire.ValidateLogBatch(b)), true
	case "log_row":
		var in LogRowInput
		if err := decodeStrict(c.Input, &in); err != nil {
			return "input: " + err.Error(), true
		}
		r := &telemetryv1.LogRow{Ts: telemetryNow, EndpointId: vecID("endpoint"), QnameWire: wireNameOfLen(11), Qtype: 1,
			Protocol: commonv1.Protocol_PROTOCOL_DOH, Action: commonv1.Action_ACTION_BLOCK, DecisionStage: commonv1.Stage_STAGE_RULE,
			DecisionRef: []byte(in.DecisionRef), TrafficCat: in.TrafficCat}
		for _, n := range in.Chain {
			r.CnameChain = append(r.CnameChain, wireNameOfLen(n))
		}
		return wireVerdict(c.Expect, wire.ValidateLogRow(r, telemetryNow)), true
	case "heartbeat":
		var in HeartbeatInput
		if err := decodeStrict(c.Input, &in); err != nil {
			return "input: " + err.Error(), true
		}
		h := &hubv1.Heartbeat{BlobMajorMax: 1}
		for _, f := range in.Faults {
			h.Faults = append(h.Faults, hubv1.NodeFault(f))
		}
		for i := 0; i < in.Locations; i++ {
			h.Locations = append(h.Locations, &hubv1.LocationHealth{Location: uint32(i)})
		}
		if u := in.Upgrade; u != nil {
			h.XrayUpgrade = &hubv1.XrayUpgradeState{Version: u.Version, Ok: u.Ok, Blocked: u.Blocked}
		}
		if u := in.NodeUpgrade; u != nil {
			nu, err := u.message()
			if err != nil {
				return "input: " + err.Error(), true
			}
			h.NodeUpgrade = nu
		}
		var err error
		if h.SpoolBytes, err = parseCount(in.SpoolBytes); err != nil {
			return "input: " + err.Error(), true
		}
		if h.SpoolDroppedRows, err = parseCount(in.SpoolDroppedRows); err != nil {
			return "input: " + err.Error(), true
		}
		return wireVerdict(c.Expect, wire.ValidateHeartbeat(h)), true
	case "ack":
		var in AckInput
		if err := decodeStrict(c.Input, &in); err != nil {
			return "input: " + err.Error(), true
		}
		return wireVerdict(c.Expect, wire.ValidateAck(&telemetryv1.Ack{BatchId: 1, Durable: in.Durable, Refused: telemetryv1.AckRefusal(in.Refused)})), true
	}
	return "", false
}

// ---- spool-seal -------------------------------------------------------------------

// SpoolCase opens one sealed batch with a fixed key. The batches in the file were sealed
// once, by the generator in shared/spool, and are never rebuilt at test time, so the Panel
// and the Node open the same bytes and a change of the format shows as a failed case.
type SpoolCase struct {
	ID          string      `json:"id"`
	Why         string      `json:"why"`
	Op          string      `json:"op"` // open_logs or open_counters
	Key         string      `json:"key"`
	BatchID     uint64      `json:"batch_id"`
	Count       uint32      `json:"count"`
	BucketStart int64       `json:"bucket_start"`
	Window      uint32      `json:"window"`
	Enc         string      `json:"enc"`
	Sealed      string      `json:"sealed"`
	Expect      SpoolExpect `json:"expect"`
}

// SpoolExpect is the rows an opened batch yields, one text each, or the text its error holds.
type SpoolExpect struct {
	Rows          []string `json:"rows"`
	Error         bool     `json:"error"`
	ErrorContains string   `json:"error_contains"`
}

func runSpoolSealGroup(t *testing.T, g *GroupFile) {
	var cases []SpoolCase
	if err := decodeStrict(g.Cases, &cases); err != nil {
		t.Fatalf("%s: %v", g.Group, err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			if msg := runSpoolCase(&c); msg != "" {
				t.Errorf("%s: %s\n  case: %s", c.ID, msg, c.Why)
			}
		})
	}
}

// head2 is the first two bytes of an id, as hex, and fewer for an id that is shorter.
func head2(b []byte) string {
	if len(b) > 2 {
		b = b[:2]
	}
	return hex.EncodeToString(b)
}

// spoolLogText renders one opened row the way the vector file writes it.
func spoolLogText(r *telemetryv1.LogRow) string {
	return fmt.Sprintf("ts=%d ep=%s qname=%s qtype=%d ref=%s", r.Ts, head2(r.EndpointId), hex.EncodeToString(r.QnameWire), r.Qtype, r.DecisionRef)
}

func spoolCounterText(c *telemetryv1.Counter) string {
	return fmt.Sprintf("counter ep=%s client=%d protocol=%d action=%d refusal=%d count=%d", head2(c.EndpointId), len(c.ClientId), c.Protocol, c.Action, c.Refusal, c.Count)
}

func spoolCategoryText(c *telemetryv1.CategoryCounter) string {
	return fmt.Sprintf("category ep=%s action=%d cat=%d count=%d", head2(c.EndpointId), c.Action, c.TrafficCat, c.Count)
}

func runSpoolCase(c *SpoolCase) string {
	key, err := hex.DecodeString(c.Key)
	if err != nil {
		return "key: " + err.Error()
	}
	enc, err1 := hex.DecodeString(c.Enc)
	sealed, err2 := hex.DecodeString(c.Sealed)
	if err1 != nil || err2 != nil {
		return "enc or sealed is not hex"
	}
	o, err := spool.NewOpener(key)
	if err != nil {
		return "opener: " + err.Error()
	}
	defer o.Close()
	var rows []string
	switch c.Op {
	case "open_logs":
		l, err := o.OpenLogs(&telemetryv1.LogBatch{BatchId: c.BatchID, Count: c.Count, EphemeralPub: enc, Sealed: sealed})
		if err == nil {
			for l.Next() {
				rows = append(rows, spoolLogText(l.Row()))
			}
			err = l.Err()
		}
		return spoolVerdict(c.Expect, rows, err)
	case "open_counters":
		l, err := o.OpenCounters(&telemetryv1.CountersBatch{BatchId: c.BatchID, BucketStart: c.BucketStart, Window: c.Window, EphemeralPub: enc, Sealed: sealed})
		if err == nil {
			for l.Next() {
				if x := l.Counter(); x != nil {
					rows = append(rows, spoolCounterText(x))
				} else {
					rows = append(rows, spoolCategoryText(l.Category()))
				}
			}
			err = l.Err()
		}
		return spoolVerdict(c.Expect, rows, err)
	}
	return "unknown vector op " + strconv.Quote(c.Op)
}

func spoolVerdict(e SpoolExpect, rows []string, err error) string {
	switch {
	case e.Error && e.ErrorContains == "":
		return "a negative case without error_contains"
	case e.Error && err == nil:
		return "opened, want an error containing " + strconv.Quote(e.ErrorContains)
	case e.Error && !strings.Contains(err.Error(), e.ErrorContains):
		return "error " + strconv.Quote(err.Error()) + " is for another reason than " + strconv.Quote(e.ErrorContains)
	case e.Error:
		return ""
	case err != nil:
		return "rejected: " + err.Error()
	case strings.Join(rows, "\n") != strings.Join(e.Rows, "\n"):
		return "rows\n" + strings.Join(rows, "\n") + "\nwant\n" + strings.Join(e.Rows, "\n")
	}
	return ""
}

// ---- decision-ref (a text group) ------------------------------------------------------

// decisionRefOp runs the op of the decision-ref group: decision_ref parses Input and returns
// the kind and its value, after it checks that the text formats back to Input.
func decisionRefOp(c *TextCase) (string, error) {
	switch c.Op {
	case "decision_ref":
		r, err := wire.ParseDecisionRef(c.Input)
		if err != nil {
			return "", err
		}
		if back := wire.FormatDecisionRef(r); back != c.Input {
			return "", fmt.Errorf("%q formats back as %q", c.Input, back)
		}
		switch r.Kind {
		case policy.RefRule:
			return "rule " + hex.EncodeToString(r.ID[:]), nil
		case policy.RefService:
			return fmt.Sprintf("service %d", r.Wire), nil
		case policy.RefFilter:
			return fmt.Sprintf("filter %d", r.Wire), nil
		}
		return fmt.Sprintf("kind %d", r.Kind), nil
	}
	return "", errUnknownOp
}

// ---- node upgrade (P7 C2, p7-admin-ops 10.3) ---------------------------------------------

// NodeUpgradeInput is a Heartbeat's NodeUpgrade. Target is a decimal string so 2^53 and one past it are
// exact in JSON. State is the raw enum number, so a case can send one this shared does not define.
type NodeUpgradeInput struct {
	Target   string `json:"target"`
	State    int32  `json:"state"`
	Error    string `json:"error"`
	ErrorLen int    `json:"error_len"`
}

func (u *NodeUpgradeInput) message() (*hubv1.NodeUpgrade, error) {
	target, err := parseCount(u.Target)
	if err != nil {
		return nil, err
	}
	e := u.Error
	if u.ErrorLen > 0 {
		e = strings.Repeat("a", u.ErrorLen)
	}
	return &hubv1.NodeUpgrade{Target: target, State: hubv1.NodeUpgradeState(u.State), Error: e}, nil
}

// NodeConfigInput: wire.ValidateNodeConfig on a minimal valid NodeConfig with node_target_version set.
type NodeConfigInput struct {
	NodeTargetVersion string `json:"node_target_version"`
}

func runNodeConfigP7(c *TelemetryValidateCase) (string, bool) {
	if c.Op != "node_config" {
		return "", false
	}
	var in NodeConfigInput
	if err := decodeStrict(c.Input, &in); err != nil {
		return "input: " + err.Error(), true
	}
	v, err := parseCount(in.NodeTargetVersion)
	if err != nil {
		return "input: " + err.Error(), true
	}
	ip := []byte{10, 0, 0, 1}
	cfg := &hubv1.NodeConfig{DnsBindIp: ip, DnsAdvertisedIp: ip, ProxyBindIp: ip, ProxyAdvertisedIp: ip, Zones: []string{"dns.ctrlz.test"}, Mode: 1, NodeTargetVersion: v}
	return wireVerdict(c.Expect, wire.ValidateNodeConfig(cfg)), true
}
