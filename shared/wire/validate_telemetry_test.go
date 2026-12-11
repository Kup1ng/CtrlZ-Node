package wire

import (
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
)

const telNow = 1_800_000_000 // a multiple of 300

func activity(mut func(*telemetryv1.ActivityEntry)) *telemetryv1.ActivityBatch {
	e := &telemetryv1.ActivityEntry{
		EndpointId: make([]byte, 16), SourceIpHash: make([]byte, 16), ClientLabel: "default",
		Protocol: commonv1.Protocol_PROTOCOL_UDP, FirstSeenBucket: telNow - 600, LastSeenBucket: telNow - 300,
	}
	if mut != nil {
		mut(e)
	}
	return &telemetryv1.ActivityBatch{Entries: []*telemetryv1.ActivityEntry{e}}
}

// L2-F16: the one free-text field of an activity batch is a client label.
func TestActivityBatchClientLabel(t *testing.T) {
	for _, good := range []string{"default", "kid", "a", "tv-1", strings.Repeat("a", 36)} {
		if err := ValidateActivityBatch(activity(func(e *telemetryv1.ActivityEntry) { e.ClientLabel = good }), telNow); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{"", "x' OR 1=1 --\n<script>", "Kid", "-a", "a-", "a b", "a.b", "é", strings.Repeat("a", 37)} {
		if ValidateActivityBatch(activity(func(e *telemetryv1.ActivityEntry) { e.ClientLabel = bad }), telNow) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The plan's heartbeat names the source by a claim id or a source IP hash, or by neither. A
// Plain DNS query from a claimed address has a claim and no hash, and a query
// that names no client sends the label "default"; neither may fail the batch.
func TestActivityEntryHasAtMostOneSource(t *testing.T) {
	claim := make([]byte, 16)
	cases := []struct {
		name string
		mut  func(*telemetryv1.ActivityEntry)
		ok   bool
	}{
		{"hash only", nil, true},
		{"claim only", func(e *telemetryv1.ActivityEntry) { e.ClaimId, e.SourceIpHash = claim, nil }, true},
		{"claim only, no client", func(e *telemetryv1.ActivityEntry) { e.ClaimId, e.SourceIpHash, e.ClientLabel = claim, nil, "default" }, true},
		{"both", func(e *telemetryv1.ActivityEntry) { e.ClaimId = claim }, false},
		{"neither (p4-nodes 7.6: the source is in no claim and no authorized prefix)", func(e *telemetryv1.ActivityEntry) { e.SourceIpHash = nil }, true},
		{"neither, empty label", func(e *telemetryv1.ActivityEntry) { e.SourceIpHash, e.ClientLabel = nil, "" }, false},
		{"neither, empty hash and claim slices", func(e *telemetryv1.ActivityEntry) { e.SourceIpHash, e.ClaimId = []byte{}, []byte{} }, true},
		{"claim of 15 bytes", func(e *telemetryv1.ActivityEntry) { e.ClaimId, e.SourceIpHash = claim[:15], nil }, false},
		{"hash of 15 bytes", func(e *telemetryv1.ActivityEntry) { e.SourceIpHash = e.SourceIpHash[:15] }, false},
		{"claim and no label", func(e *telemetryv1.ActivityEntry) { e.ClaimId, e.SourceIpHash, e.ClientLabel = claim, nil, "" }, false},
	}
	for _, c := range cases {
		err := ValidateActivityBatch(activity(c.mut), telNow)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", c.name, err, c.ok)
		}
	}
}

// Activity buckets are held to the receiver's clock: the hub keeps the maximum
// last_seen over nodes, so a bucket far ahead would keep a claim "seen" forever.
func TestActivityBucketsAreBoundedByTheClock(t *testing.T) {
	set := func(first, last int64) func(*telemetryv1.ActivityEntry) {
		return func(e *telemetryv1.ActivityEntry) { e.FirstSeenBucket, e.LastSeenBucket = first, last }
	}
	cases := []struct {
		name string
		mut  func(*telemetryv1.ActivityEntry)
		ok   bool
	}{
		{"the current bucket", set(telNow, telNow), true},
		{"oldest allowed", set(telNow-MaxSpoolAge, telNow-MaxSpoolAge), true},
		{"a spool flushed after 29 days", set(telNow-29*86400, telNow-29*86400+3000), true},
		{"older than the spool lifetime", set(telNow-MaxSpoolAge-300, telNow-MaxSpoolAge-300), false},
		{"one bucket ahead", set(telNow, telNow+300), true},
		{"far in the future", set(telNow, 4_611_686_018_427_387_900/300*300), false},
		{"year 2100", set(4_102_444_800/300*300, 4_102_444_800/300*300), false},
		{"negative", set(-600, -300), false},
		{"first bucket ancient, last current", set(0, telNow), false},
	}
	for _, c := range cases {
		err := ValidateActivityBatch(activity(c.mut), telNow)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", c.name, err, c.ok)
		}
	}
}

func wireOf(s string) []byte {
	n := names.MustString(s)
	return n.Wire()
}

func goodLogRow() *telemetryv1.LogRow {
	return &telemetryv1.LogRow{
		Ts: telNow, EndpointId: make([]byte, 16), ClientId: make([]byte, 16),
		ProfileId: make([]byte, 16), Profile2Id: make([]byte, 16), ScheduleWindowId: make([]byte, 16),
		QnameWire: wireOf("a.example"), Qtype: 1, Rcode: 0,
		Protocol: commonv1.Protocol_PROTOCOL_DOH, Action: commonv1.Action_ACTION_BLOCK, DecisionStage: commonv1.Stage_STAGE_FILTER,
		DecisionRef: []byte("filter:65535"), Location: 0xFFFF, SourceIp: []byte{5, 160, 0, 1},
		SourceCountry: "IR", AnswerCountry: "us",
		CnameChain: [][]byte{wireOf("b.example")},
	}
}

// Every id of a row has one width, decision_ref is bounded by its text form,
// and the small fields have the shapes their columns can hold.
func TestValidateLogRow(t *testing.T) {
	if err := ValidateLogRow(goodLogRow(), telNow); err != nil {
		t.Fatalf("the control row: %v", err)
	}
	empty := goodLogRow()
	empty.ClientId, empty.ProfileId, empty.Profile2Id, empty.ScheduleWindowId = nil, nil, nil, nil
	empty.DecisionRef, empty.SourceCountry, empty.AnswerCountry, empty.CnameChain, empty.Location = nil, "", "", nil, 0
	if err := ValidateLogRow(empty, telNow); err != nil {
		t.Errorf("a row with every optional field absent: %v", err)
	}
	chain := func(n int) [][]byte {
		out := make([][]byte, n)
		for i := range out {
			out[i] = wireOf("b.example")
		}
		return out
	}
	// chainOf is a chain whose names together are exactly n wire bytes: names of 255 bytes
	// and a last one that makes up the rest (4 bytes at least).
	chainOf := func(n int) [][]byte {
		long := append([]byte{}, 63)
		long = append(long, make([]byte, 63)...)
		long = append(long, 63)
		long = append(long, make([]byte, 63)...)
		long = append(long, 63)
		long = append(long, make([]byte, 63)...)
		long = append(long, 61)
		long = append(long, make([]byte, 61)...)
		long = append(long, 0) // 255 bytes
		var out [][]byte
		for n >= 255+4 {
			out = append(out, long)
			n -= 255
		}
		return append(out, append(append([]byte{byte(n - 2)}, make([]byte, n-2)...), 0))
	}
	cases := []struct {
		name string
		mut  func(*telemetryv1.LogRow)
		ok   bool
	}{
		{"profile_id of 3 bytes", func(r *telemetryv1.LogRow) { r.ProfileId = make([]byte, 3) }, false},
		{"profile_id of 17 bytes", func(r *telemetryv1.LogRow) { r.ProfileId = make([]byte, 17) }, false},
		{"profile2_id of 200 bytes", func(r *telemetryv1.LogRow) { r.Profile2Id = make([]byte, 200) }, false},
		{"schedule_window_id of 1 byte", func(r *telemetryv1.LogRow) { r.ScheduleWindowId = make([]byte, 1) }, false},
		{"client_id of 15 bytes", func(r *telemetryv1.LogRow) { r.ClientId = make([]byte, 15) }, false},
		{"decision_ref of the bound in zero bytes is not the grammar", func(r *telemetryv1.LogRow) { r.DecisionRef = make([]byte, MaxDecisionRefBytes) }, false},
		{"decision_ref one byte over the bound", func(r *telemetryv1.LogRow) { r.DecisionRef = make([]byte, MaxDecisionRefBytes+1) }, false},
		{"decision_ref of 1 MiB", func(r *telemetryv1.LogRow) { r.DecisionRef = make([]byte, 1<<20) }, false},
		{"decision_ref of a rule id", func(r *telemetryv1.LogRow) { r.DecisionRef = []byte("rule:" + strings.Repeat("ab", 16)) }, true},
		{"location 65535", func(r *telemetryv1.LogRow) { r.Location = 0xFFFF }, true},
		{"location 65536", func(r *telemetryv1.LogRow) { r.Location = 0x10000 }, false},
		{"location 2^31", func(r *telemetryv1.LogRow) { r.Location = 1 << 31 }, false},
		{"source_country of one letter", func(r *telemetryv1.LogRow) { r.SourceCountry = "I" }, false},
		{"source_country NUL and <", func(r *telemetryv1.LogRow) { r.SourceCountry = "\x00<" }, false},
		{"source_country digits", func(r *telemetryv1.LogRow) { r.SourceCountry = "I1" }, false},
		{"source_country of three letters", func(r *telemetryv1.LogRow) { r.SourceCountry = "IRN" }, false},
		{"answer_country invalid UTF-8", func(r *telemetryv1.LogRow) { r.AnswerCountry = "\xff\xff" }, false},
		{"answer_country just outside the letters", func(r *telemetryv1.LogRow) { r.AnswerCountry = "[a" }, false},
		{"answer_country lower case", func(r *telemetryv1.LogRow) { r.AnswerCountry = "zz" }, true},
		{"cname_chain at the walk limit", func(r *telemetryv1.LogRow) { r.CnameChain = chain(MaxCNAMEChain) }, true},
		{"cname_chain one hop over", func(r *telemetryv1.LogRow) { r.CnameChain = chain(MaxCNAMEChain + 1) }, false},
		{"cname_chain of 5000 hops", func(r *telemetryv1.LogRow) { r.CnameChain = chain(5000) }, false},
		{"cname_chain of exactly MaxLogChainBytes", func(r *telemetryv1.LogRow) { r.CnameChain = chainOf(MaxLogChainBytes) }, true},
		{"cname_chain one byte over MaxLogChainBytes", func(r *telemetryv1.LogRow) { r.CnameChain = chainOf(MaxLogChainBytes + 1) }, false},
		{"traffic_cat 65535", func(r *telemetryv1.LogRow) { r.TrafficCat = 0xFFFF }, true},
		{"traffic_cat 65536", func(r *telemetryv1.LogRow) { r.TrafficCat = 0x10000 }, false},
		{"decision_ref empty", func(r *telemetryv1.LogRow) { r.DecisionRef = nil }, true},
		{"decision_ref default", func(r *telemetryv1.LogRow) { r.DecisionRef = []byte("default") }, true},
		{"decision_ref degraded", func(r *telemetryv1.LogRow) { r.DecisionRef = []byte("degraded") }, true},
		{"decision_ref service u32 max", func(r *telemetryv1.LogRow) { r.DecisionRef = []byte("service:4294967295") }, true},
		{"decision_ref service past u32", func(r *telemetryv1.LogRow) { r.DecisionRef = []byte("service:4294967296") }, false},
		{"decision_ref filter u16 max", func(r *telemetryv1.LogRow) { r.DecisionRef = []byte("filter:65535") }, true},
		{"decision_ref filter past u16", func(r *telemetryv1.LogRow) { r.DecisionRef = []byte("filter:65536") }, false},
		{"decision_ref filter with a leading zero", func(r *telemetryv1.LogRow) { r.DecisionRef = []byte("filter:07") }, false},
		{"decision_ref rule in upper case", func(r *telemetryv1.LogRow) { r.DecisionRef = []byte("rule:" + strings.Repeat("AB", 16)) }, false},
		{"decision_ref rule of 31 hex digits", func(r *telemetryv1.LogRow) { r.DecisionRef = []byte("rule:" + strings.Repeat("a", 31)) }, false},
		{"decision_ref of a kind that does not exist", func(r *telemetryv1.LogRow) { r.DecisionRef = []byte("other") }, false},
	}
	for _, c := range cases {
		r := goodLogRow()
		c.mut(r)
		if err := ValidateLogRow(r, telNow); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", c.name, err, c.ok)
		}
	}
}

func TestValidateLogRowTime(t *testing.T) {
	qn := names.MustString("a.example")
	row := func(ts int64) *telemetryv1.LogRow {
		return &telemetryv1.LogRow{
			Ts: ts, EndpointId: make([]byte, 16), QnameWire: qn.Wire(),
			Protocol: commonv1.Protocol_PROTOCOL_UDP, Action: commonv1.Action_ACTION_BLOCK, DecisionStage: commonv1.Stage_STAGE_RULE,
		}
	}
	for ts, ok := range map[int64]bool{
		telNow: true, telNow - 60: true, telNow + MaxObservationSkew: true, telNow - MaxSpoolAge: true,
		telNow - MaxSpoolAge - 1: false, telNow + MaxObservationSkew + 1: false, -1: false, 0: false, 1 << 62: false,
	} {
		if err := ValidateLogRow(row(ts), telNow); (err == nil) != ok {
			t.Errorf("ts %d: err = %v, want ok=%v", ts, err, ok)
		}
	}
	if ValidateLogRow(nil, telNow) == nil {
		t.Error("nil accepted")
	}
}

func TestValidateLogBatch(t *testing.T) {
	good := func() *telemetryv1.LogBatch {
		return &telemetryv1.LogBatch{BatchId: 1, Count: 10, EphemeralPub: make([]byte, 32), Sealed: []byte{1, 2, 3}}
	}
	if err := ValidateLogBatch(good()); err != nil {
		t.Fatalf("a good batch: %v", err)
	}
	// The bounds themselves are accepted.
	b := good()
	b.Count, b.Sealed = MaxLogRowsPerBatch, make([]byte, MaxSealedLogBatch)
	if err := ValidateLogBatch(b); err != nil {
		t.Errorf("a batch at both caps: %v", err)
	}
	for name, mut := range map[string]func(*telemetryv1.LogBatch){
		"count 0":                       func(b *telemetryv1.LogBatch) { b.Count = 0 },
		"count over the cap":            func(b *telemetryv1.LogBatch) { b.Count = MaxLogRowsPerBatch + 1 },
		"31-byte key":                   func(b *telemetryv1.LogBatch) { b.EphemeralPub = make([]byte, 31) },
		"no key":                        func(b *telemetryv1.LogBatch) { b.EphemeralPub = nil },
		"a nonce of 12":                 func(b *telemetryv1.LogBatch) { b.Nonce = make([]byte, 12) },
		"a nonce of 24":                 func(b *telemetryv1.LogBatch) { b.Nonce = make([]byte, 24) },
		"a nonce of 1":                  func(b *telemetryv1.LogBatch) { b.Nonce = make([]byte, 1) },
		"count of 100,000 (the P4 cap)": func(b *telemetryv1.LogBatch) { b.Count = 100_000 },
		"empty sealed":                  func(b *telemetryv1.LogBatch) { b.Sealed = nil },
		"sealed over the cap": func(b *telemetryv1.LogBatch) {
			b.Sealed = make([]byte, MaxSealedLogBatch+1)
		},
	} {
		b := good()
		mut(b)
		if ValidateLogBatch(b) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if ValidateLogBatch(nil) == nil {
		t.Error("nil accepted")
	}
}

func TestValidateCountersBatch(t *testing.T) {
	sealed := func() *telemetryv1.CountersBatch {
		return &telemetryv1.CountersBatch{BatchId: 1, BucketStart: telNow - 300, Window: 300, EphemeralPub: make([]byte, 32), Sealed: []byte{1, 2, 3}}
	}
	lost := func() *telemetryv1.CountersBatch {
		return &telemetryv1.CountersBatch{BatchId: 2, BucketStart: telNow - 1800*4, Window: 1800, Lost: true}
	}
	for name, b := range map[string]*telemetryv1.CountersBatch{
		"sealed": sealed(), "lost": lost(), "free": freeBatch(nil),
		"sealed of 30 minutes": func() *telemetryv1.CountersBatch {
			b := sealed()
			b.Window, b.BucketStart = 1800, telNow-1800
			return b
		}(),
		"sealed at its cap":     func() *telemetryv1.CountersBatch { b := sealed(); b.Sealed = make([]byte, MaxSealedCounters); return b }(),
		"sealed at the age cap": func() *telemetryv1.CountersBatch { b := sealed(); b.BucketStart = telNow - MaxSpoolAge; return b }(),
		"lost at its age cap":   func() *telemetryv1.CountersBatch { b := lost(); b.BucketStart = telNow - MaxLostAge; return b }(),
	} {
		if err := ValidateCountersBatch(b, telNow); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, mut := range map[string]func(*telemetryv1.CountersBatch){
		"sealed with a window of 600":         func(b *telemetryv1.CountersBatch) { b.Window = 600 },
		"sealed with no window":               func(b *telemetryv1.CountersBatch) { b.Window = 0 },
		"sealed off its window":               func(b *telemetryv1.CountersBatch) { b.BucketStart = telNow - 301 },
		"sealed of 30 minutes off its window": func(b *telemetryv1.CountersBatch) { b.Window, b.BucketStart = 1800, telNow-300 },
		"sealed with no key":                  func(b *telemetryv1.CountersBatch) { b.EphemeralPub = nil },
		"sealed with a key of 31 bytes":       func(b *telemetryv1.CountersBatch) { b.EphemeralPub = make([]byte, 31) },
		"sealed over its cap":                 func(b *telemetryv1.CountersBatch) { b.Sealed = make([]byte, MaxSealedCounters+1) },
		"sealed in the future":                func(b *telemetryv1.CountersBatch) { b.BucketStart = telNow + 3600 },
		"sealed too old":                      func(b *telemetryv1.CountersBatch) { b.BucketStart = telNow - MaxSpoolAge - 300 },
		"sealed with a negative bucket":       func(b *telemetryv1.CountersBatch) { b.BucketStart = -300 },
		"sealed and lost":                     func(b *telemetryv1.CountersBatch) { b.Lost = true },
		"sealed and free":                     func(b *telemetryv1.CountersBatch) { b.Free = freeBatch(nil).Free },
		"nothing at all":                      func(b *telemetryv1.CountersBatch) { b.Sealed, b.EphemeralPub, b.Window = nil, nil, 0 },
	} {
		b := sealed()
		mut(b)
		if ValidateCountersBatch(b, telNow) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, mut := range map[string]func(*telemetryv1.CountersBatch){
		"lost with a window of 900": func(b *telemetryv1.CountersBatch) { b.Window = 900 },
		"lost off its window":       func(b *telemetryv1.CountersBatch) { b.BucketStart += 300 },
		"lost older than 35 days":   func(b *telemetryv1.CountersBatch) { b.BucketStart = telNow - MaxLostAge - 1800 },
		"lost of 400 days":          func(b *telemetryv1.CountersBatch) { b.BucketStart = telNow - 400*86400 },
		"lost in the future":        func(b *telemetryv1.CountersBatch) { b.BucketStart = telNow + 3600 },
		"lost with a key":           func(b *telemetryv1.CountersBatch) { b.EphemeralPub = make([]byte, 32) },
	} {
		b := lost()
		mut(b)
		if ValidateCountersBatch(b, telNow) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, mut := range map[string]func(*telemetryv1.CountersBatch){
		"free with a window": func(b *telemetryv1.CountersBatch) { b.Window = 300 },
		"free with a key":    func(b *telemetryv1.CountersBatch) { b.EphemeralPub = make([]byte, 32) },
		"free too old":       func(b *telemetryv1.CountersBatch) { b.BucketStart = telNow - MaxSpoolAge - 300 },
		"free in the future": func(b *telemetryv1.CountersBatch) { b.BucketStart = telNow + 3600 },
	} {
		b := freeBatch(mut)
		if ValidateCountersBatch(b, telNow) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if ValidateCountersBatch(nil, telNow) == nil {
		t.Error("nil accepted")
	}
}

// ValidateCounterRows at each bound of 3.2 item 3 and one past it.
func TestValidateCounterRows(t *testing.T) {
	ep := make([]byte, 16)
	counter := func(mut func(*telemetryv1.Counter)) *telemetryv1.CounterRows {
		c := &telemetryv1.Counter{EndpointId: ep, Protocol: commonv1.Protocol_PROTOCOL_DOH, Action: commonv1.Action_ACTION_BYPASS, Count: 12}
		if mut != nil {
			mut(c)
		}
		return &telemetryv1.CounterRows{Counters: []*telemetryv1.Counter{c}}
	}
	category := func(mut func(*telemetryv1.CategoryCounter)) *telemetryv1.CounterRows {
		c := &telemetryv1.CategoryCounter{EndpointId: ep, Action: commonv1.Action_ACTION_BLOCK, TrafficCat: 9, Count: 3}
		if mut != nil {
			mut(c)
		}
		return &telemetryv1.CounterRows{Categories: []*telemetryv1.CategoryCounter{c}}
	}
	ceiling := uint64(MaxHeartbeatQPS) * 300
	good := map[string]*telemetryv1.CounterRows{
		"a counter": counter(nil),
		"a refusal": counter(func(c *telemetryv1.Counter) {
			c.Action, c.Refusal = 0, telemetryv1.RefusalReason_REFUSAL_REASON_REVOKED
		}),
		"every id": counter(func(c *telemetryv1.Counter) {
			c.ClientId, c.ProfileId, c.Profile2Id = make([]byte, 16), make([]byte, 16), make([]byte, 16)
		}),
		"a count at the ceiling":          counter(func(c *telemetryv1.Counter) { c.Count = ceiling }),
		"a category":                      category(nil),
		"a category at traffic_cat max":   category(func(c *telemetryv1.CategoryCounter) { c.TrafficCat = 0xFFFF }),
		"a category count at the ceiling": category(func(c *telemetryv1.CategoryCounter) { c.Count = ceiling }),
	}
	for name, r := range good {
		if err := ValidateCounterRows(r, 300); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The ceiling is per window: 30 minutes allows six times as much.
	if err := ValidateCounterRows(counter(func(c *telemetryv1.Counter) { c.Count = ceiling + 1 }), 1800); err != nil {
		t.Errorf("a count past the 5-minute ceiling in a 30-minute window: %v", err)
	}
	bad := map[string]*telemetryv1.CounterRows{
		"a nil item":                    {Counters: []*telemetryv1.Counter{nil}},
		"a nil category":                {Categories: []*telemetryv1.CategoryCounter{nil}},
		"an endpoint of 15 bytes":       counter(func(c *telemetryv1.Counter) { c.EndpointId = make([]byte, 15) }),
		"a client_id of 15 bytes":       counter(func(c *telemetryv1.Counter) { c.ClientId = make([]byte, 15) }),
		"a profile_id of 17 bytes":      counter(func(c *telemetryv1.Counter) { c.ProfileId = make([]byte, 17) }),
		"a profile2_id of 1 byte":       counter(func(c *telemetryv1.Counter) { c.Profile2Id = make([]byte, 1) }),
		"protocol 0":                    counter(func(c *telemetryv1.Counter) { c.Protocol = 0 }),
		"protocol 9":                    counter(func(c *telemetryv1.Counter) { c.Protocol = 9 }),
		"neither action nor refusal":    counter(func(c *telemetryv1.Counter) { c.Action = 0 }),
		"both action and refusal":       counter(func(c *telemetryv1.Counter) { c.Refusal = telemetryv1.RefusalReason_REFUSAL_REASON_REVOKED }),
		"action 4":                      counter(func(c *telemetryv1.Counter) { c.Action = 4 }),
		"refusal 4":                     counter(func(c *telemetryv1.Counter) { c.Action, c.Refusal = 0, 4 }),
		"a count of 0":                  counter(func(c *telemetryv1.Counter) { c.Count = 0 }),
		"a count over the ceiling":      counter(func(c *telemetryv1.Counter) { c.Count = ceiling + 1 }),
		"a count of 2^64-1":             counter(func(c *telemetryv1.Counter) { c.Count = 1<<64 - 1 }),
		"a category of 15 bytes":        category(func(c *telemetryv1.CategoryCounter) { c.EndpointId = make([]byte, 15) }),
		"a category profile of 3 bytes": category(func(c *telemetryv1.CategoryCounter) { c.ProfileId = make([]byte, 3) }),
		"a category with no action":     category(func(c *telemetryv1.CategoryCounter) { c.Action = 0 }),
		"a category with action 4":      category(func(c *telemetryv1.CategoryCounter) { c.Action = 4 }),
		"traffic_cat 65536":             category(func(c *telemetryv1.CategoryCounter) { c.TrafficCat = 0x10000 }),
		"a category count of 0":         category(func(c *telemetryv1.CategoryCounter) { c.Count = 0 }),
		"a category count over":         category(func(c *telemetryv1.CategoryCounter) { c.Count = ceiling + 1 }),
		"a category count of 2^64-1":    category(func(c *telemetryv1.CategoryCounter) { c.Count = 1<<64 - 1 }),
	}
	two := counter(nil)
	two.Counters = append(two.Counters, proto.Clone(two.Counters[0]).(*telemetryv1.Counter))
	bad["two counters with one key"] = two
	sum := counter(func(c *telemetryv1.Counter) { c.Count = ceiling })
	sum.Counters = append(sum.Counters, &telemetryv1.Counter{EndpointId: ep, Protocol: commonv1.Protocol_PROTOCOL_UDP, Action: commonv1.Action_ACTION_BLOCK, Count: 1})
	bad["counters that add up past the ceiling"] = sum
	cs := category(func(c *telemetryv1.CategoryCounter) { c.Count = ceiling })
	cs.Categories = append(cs.Categories, &telemetryv1.CategoryCounter{EndpointId: ep, Action: commonv1.Action_ACTION_BLOCK, TrafficCat: 10, Count: 1})
	bad["categories that add up past the ceiling"] = cs
	dup := category(nil)
	dup.Categories = append(dup.Categories, proto.Clone(dup.Categories[0]).(*telemetryv1.CategoryCounter))
	bad["two categories with one key"] = dup
	for name, r := range bad {
		if ValidateCounterRows(r, 300) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A key that differs in one id field is another key.
	ok := counter(nil)
	other := proto.Clone(ok.Counters[0]).(*telemetryv1.Counter)
	other.ClientId = make([]byte, 16)
	ok.Counters = append(ok.Counters, other)
	if err := ValidateCounterRows(ok, 300); err != nil {
		t.Errorf("two counters whose keys differ in client_id: %v", err)
	}
	if ValidateCounterRows(nil, 300) == nil || ValidateCounterRows(counter(nil), 600) == nil || ValidateCounterRows(counter(nil), 0) == nil {
		t.Error("a nil message or a window of 600 or 0 accepted")
	}
	// 20,000 items at most, of both kinds together.
	many := &telemetryv1.CounterRows{}
	for i := 0; i < MaxCounterRowItems; i++ {
		id := make([]byte, 16)
		id[0], id[1] = byte(i>>8), byte(i)
		many.Counters = append(many.Counters, &telemetryv1.Counter{EndpointId: id, Protocol: commonv1.Protocol_PROTOCOL_UDP, Action: commonv1.Action_ACTION_BLOCK, Count: 1})
	}
	if err := ValidateCounterRows(many, 300); err != nil {
		t.Errorf("%d items: %v", MaxCounterRowItems, err)
	}
	many.Categories = []*telemetryv1.CategoryCounter{{EndpointId: ep, Action: commonv1.Action_ACTION_BLOCK, Count: 1}}
	if ValidateCounterRows(many, 300) == nil {
		t.Errorf("%d items accepted", MaxCounterRowItems+1)
	}
}

// The Ack a node receives: a refusal is never durable, and a value outside the enum is refused.
func TestValidateAck(t *testing.T) {
	for _, ok := range []*telemetryv1.Ack{
		{BatchId: 1, Durable: true},
		{BatchId: 1},
		{BatchId: 1, Refused: telemetryv1.AckRefusal_ACK_REFUSAL_INVALID},
		{BatchId: 1, Refused: telemetryv1.AckRefusal_ACK_REFUSAL_FULL},
		{BatchId: 1, Refused: telemetryv1.AckRefusal_ACK_REFUSAL_RATE},
	} {
		if err := ValidateAck(ok); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for name, a := range map[string]*telemetryv1.Ack{
		"nil":                       nil,
		"a refusal that is durable": {BatchId: 1, Durable: true, Refused: telemetryv1.AckRefusal_ACK_REFUSAL_FULL},
		"a refusal of 4":            {BatchId: 1, Refused: 4},
		"a refusal of -1":           {BatchId: 1, Refused: -1},
	} {
		if ValidateAck(a) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// An IPv4-mapped source is a second spelling of an IPv4 source: it is refused
// where the hub learns an address.
func TestSourceAddressIsNotIPv4Mapped(t *testing.T) {
	mapped := append(append(make([]byte, 10), 0xff, 0xff), 5, 160, 0, 1)
	plain4 := []byte{5, 160, 0, 1}
	v6 := make([]byte, 16)
	v6[0], v6[1], v6[15] = 0x20, 0x01, 1
	for name, c := range map[string]struct {
		ip []byte
		ok bool
	}{"4 bytes": {plain4, true}, "plain IPv6": {v6, true}, "mapped": {mapped, false}, "5 bytes": {append(plain4, 1), false}} {
		l := &hubv1.LearnedIP{EndpointId: make([]byte, 16), SourceIp: c.ip, Protocol: commonv1.Protocol_PROTOCOL_DOH, ObservedAt: telNow}
		if err := ValidateLearnedIP(l, telNow); (err == nil) != c.ok {
			t.Errorf("learned ip, %s: %v", name, err)
		}
	}
}

// Every client-streaming method of NodeHub except Control (whose messages go
// through ValidateNodeMessage) has a case in ValidateTelemetryMessage. The
// list comes from the generated descriptor, so a stream added to the proto
// without a validator fails here.
func TestEveryUploadStreamHasAValidator(t *testing.T) {
	svc := hubv1.File_ctrlz_hub_v1_hub_proto.Services().ByName("NodeHub")
	if svc == nil {
		t.Fatal("no NodeHub service in the descriptor")
	}
	var checked []string
	for i := 0; i < svc.Methods().Len(); i++ {
		m := svc.Methods().Get(i)
		if !m.IsStreamingClient() || m.Input().FullName() == (&hubv1.NodeMessage{}).ProtoReflect().Descriptor().FullName() {
			continue
		}
		mt, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName(m.Input().FullName()))
		if err != nil {
			t.Fatalf("%s: %v", m.Name(), err)
		}
		// An empty message: invalid content, but of the right type.
		err = ValidateTelemetryMessage(mt.New().Interface(), telNow)
		if errors.Is(err, errUnhandledBody) {
			t.Errorf("NodeHub.%s carries %s, which has no validator in ValidateTelemetryMessage", m.Name(), m.Input().FullName())
		}
		checked = append(checked, string(m.Name()))
	}
	if len(checked) < 3 {
		t.Fatalf("the walk found only %v; UploadLogs, UploadCounters and ReportActivity are expected", checked)
	}
	// And the dispatch reaches the validators.
	if ValidateTelemetryMessage(&telemetryv1.CountersBatch{BucketStart: -1}, telNow) == nil {
		t.Error("a bad counters batch passed through ValidateTelemetryMessage")
	}
	if ValidateTelemetryMessage(&telemetryv1.Ack{}, telNow) == nil {
		t.Error("an Ack is not an upload message")
	}
}

// The activity batch is bounded in entries, and a bucket pair that runs
// backwards is refused. Entries here are valid, so only the bound can refuse
// the batch: a nil entry would fail on its own fields and hide a loosened
// limit.
func TestActivityBatchBounds(t *testing.T) {
	if err := ValidateActivityBatch(activity(func(e *telemetryv1.ActivityEntry) {
		e.FirstSeenBucket, e.LastSeenBucket = telNow-300, telNow-600
	}), telNow); err == nil {
		t.Error("last_seen_bucket before first_seen_bucket was accepted")
	}
	many := func(n int) *telemetryv1.ActivityBatch {
		one := activity(nil).Entries[0]
		b := &telemetryv1.ActivityBatch{Entries: make([]*telemetryv1.ActivityEntry, n)}
		for i := range b.Entries {
			b.Entries[i] = one
		}
		return b
	}
	if err := ValidateActivityBatch(many(MaxActivityPerBatch), telNow); err != nil {
		t.Errorf("a batch of exactly MaxActivityPerBatch entries: %v", err)
	}
	if ValidateActivityBatch(many(MaxActivityPerBatch+1), telNow) == nil {
		t.Error("a batch of MaxActivityPerBatch+1 entries was accepted")
	}
}

// dropped_endpoints: ids of 16 bytes, at most 20,000, and dropped_more is a flag with no bound.
func TestActivityDroppedEndpoints(t *testing.T) {
	with := func(n int, size int) *telemetryv1.ActivityBatch {
		b := activity(nil)
		for i := 0; i < n; i++ {
			b.DroppedEndpoints = append(b.DroppedEndpoints, make([]byte, size))
		}
		return b
	}
	for name, c := range map[string]struct {
		b  *telemetryv1.ActivityBatch
		ok bool
	}{
		"none":                 {with(0, 16), true},
		"20,000 ids":           {with(MaxDroppedEndpoints, 16), true},
		"20,001 ids":           {with(MaxDroppedEndpoints+1, 16), false},
		"an id of 15 bytes":    {with(1, 15), false},
		"an id of 17 bytes":    {with(1, 17), false},
		"an empty id":          {with(1, 0), false},
		"dropped_more alone":   {func() *telemetryv1.ActivityBatch { b := activity(nil); b.DroppedMore = true; return b }(), true},
		"dropped_more and ids": {func() *telemetryv1.ActivityBatch { b := with(3, 16); b.DroppedMore = true; return b }(), true},
	} {
		if err := ValidateActivityBatch(c.b, telNow); (err == nil) != c.ok {
			t.Errorf("%s: %v, want ok=%v", name, err, c.ok)
		}
	}
}

func TestLogRowCost(t *testing.T) {
	r := goodLogRow()
	size := proto.Size(r)
	if got, want := LogRowCost(r), 1+size/256; got != want {
		t.Errorf("cost %d, want %d for %d bytes", got, want, size)
	}
	// Sweep rows of every size from the smallest to past four steps of 256: each costs one plus one
	// for every whole 256 bytes of its encoded form.
	cost := func(extra int) (int, int) {
		x := goodLogRow()
		x.QnameWire = nil
		x.CnameChain = [][]byte{make([]byte, extra)}
		return proto.Size(x), LogRowCost(x)
	}
	seen := map[int]bool{}
	for extra := 0; extra < 1300; extra++ {
		n, c := cost(extra)
		if c != 1+n/256 {
			t.Fatalf("%d bytes cost %d", n, c)
		}
		seen[c] = true
	}
	if !seen[1] || !seen[2] || !seen[5] {
		t.Errorf("the sweep did not cross the steps of 256: %v", seen)
	}
}
