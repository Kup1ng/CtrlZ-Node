package wire

// p5-analytics 11.2 A3: every streaming method and oneof member of SC 12 has a validator and a
// fuzz seed. The two walks over the descriptors (TestEveryUploadStreamHasAValidator,
// TestEveryNodeMessageMemberHasAValidator) hold the validators; this file holds the seeds. A seed
// has to pass its validator: bytes that are refused at the first field leave the fuzzer to find
// the rest of the message by chance.

import (
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
)

// uploadSeeds is what a node sends on the client streams other than Control. CountersBatch has
// three parts of which exactly one is set, and each is a message of its own to the validator.
func uploadSeeds() []proto.Message {
	return []proto.Message{
		&telemetryv1.LogBatch{BatchId: 1, Count: 1, EphemeralPub: make([]byte, logEphemeralKeyBytes), Sealed: []byte{1, 2, 3}},
		&telemetryv1.CountersBatch{BatchId: 2, BucketStart: telNow - 600, Window: CounterWindowShort,
			EphemeralPub: make([]byte, logEphemeralKeyBytes), Sealed: []byte{1, 2, 3}},
		&telemetryv1.CountersBatch{BatchId: 3, BucketStart: telNow - 3600, Window: CounterWindowLong, Lost: true},
		freeBatch(nil),
		activity(nil),
	}
}

// openedSeeds is what the hub reads out of a sealed field, which no descriptor walk of the
// streams can name: the rows of a LogBatch and the content of a sealed CountersBatch.
func openedSeeds() (*telemetryv1.LogRow, *telemetryv1.CounterRows) {
	ep := make([]byte, 16)
	return goodLogRow(), &telemetryv1.CounterRows{
		Counters:   []*telemetryv1.Counter{{EndpointId: ep, Protocol: commonv1.Protocol_PROTOCOL_DOH, Action: commonv1.Action_ACTION_BYPASS, Count: 12}},
		Categories: []*telemetryv1.CategoryCounter{{EndpointId: ep, Action: commonv1.Action_ACTION_BLOCK, TrafficCat: 9, Count: 3}},
	}
}

// Every member of NodeMessage and every message of a client stream has a seed that passes its
// validator. The lists come from the descriptors, so a member added to the proto fails here until
// it has one (the mutants of this: a seed taken out of either list).
func TestEveryStreamMemberHasAFuzzSeed(t *testing.T) {
	seeded := map[protoreflect.FieldNumber]bool{}
	body := (&hubv1.NodeMessage{}).ProtoReflect().Descriptor().Oneofs().ByName("body")
	for _, m := range nodeMessageSeeds() {
		if err := ValidateNodeMessage(m, 100); err != nil {
			t.Errorf("a NodeMessage seed is refused: %v", err)
			continue
		}
		seeded[m.ProtoReflect().WhichOneof(body).Number()] = true
	}
	for i := 0; i < body.Fields().Len(); i++ {
		if f := body.Fields().Get(i); !seeded[f.Number()] {
			t.Errorf("NodeMessage.%s has no fuzz seed in nodeMessageSeeds", f.Name())
		}
	}

	sent := map[protoreflect.FullName]bool{}
	parts := map[string]bool{}
	for _, m := range uploadSeeds() {
		if err := ValidateTelemetryMessage(m, telNow); err != nil {
			t.Errorf("an upload seed is refused: %v", err)
			continue
		}
		sent[m.ProtoReflect().Descriptor().FullName()] = true
		if b, ok := m.(*telemetryv1.CountersBatch); ok {
			parts["free"] = parts["free"] || len(b.Free) != 0
			parts["sealed"] = parts["sealed"] || len(b.Sealed) != 0
			parts["lost"] = parts["lost"] || b.Lost
		}
	}
	svc := hubv1.File_ctrlz_hub_v1_hub_proto.Services().ByName("NodeHub")
	walked := 0
	for i := 0; i < svc.Methods().Len(); i++ {
		m := svc.Methods().Get(i)
		if !m.IsStreamingClient() || m.Input().FullName() == (&hubv1.NodeMessage{}).ProtoReflect().Descriptor().FullName() {
			continue
		}
		walked++
		if !sent[m.Input().FullName()] {
			t.Errorf("NodeHub.%s carries %s, which has no fuzz seed in uploadSeeds", m.Name(), m.Input().FullName())
		}
	}
	if walked < 3 {
		t.Fatalf("the walk found %d client streams; UploadLogs, UploadCounters and ReportActivity are expected", walked)
	}
	for _, p := range []string{"free", "sealed", "lost"} {
		if !parts[p] {
			t.Errorf("no CountersBatch seed with the %s part", p)
		}
	}

	// What no walk reaches: the contents of the sealed fields and the order the hub sends.
	row, rows := openedSeeds()
	if err := ValidateLogRow(row, telNow); err != nil {
		t.Errorf("the LogRow seed is refused: %v", err)
	}
	if err := ValidateCounterRows(rows, CounterWindowShort); err != nil {
		t.Errorf("the CounterRows seed is refused: %v", err)
	}
	if err := ValidateDomainTest(goodDomainTest()); err != nil {
		t.Errorf("the DomainTest seed is refused: %v", err)
	}
}

// FuzzValidateTelemetryMessage: whatever bytes arrive on an upload stream or come out of a sealed
// field, validating the decoded message never panics, and a header that passes has the shape the
// hub relies on before it opens anything.
func FuzzValidateTelemetryMessage(f *testing.F) {
	add := func(which uint8, m proto.Message) {
		b, err := proto.Marshal(m)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(which, b)
	}
	row, rows := openedSeeds()
	for _, m := range uploadSeeds() {
		switch m.(type) {
		case *telemetryv1.LogBatch:
			add(0, m)
		case *telemetryv1.CountersBatch:
			add(1, m)
		case *telemetryv1.ActivityBatch:
			add(2, m)
		default:
			f.Fatalf("an upload seed of %T has no case in this fuzzer", m)
		}
	}
	add(3, rows)
	add(4, row)
	f.Fuzz(func(t *testing.T, which uint8, data []byte) {
		switch which % 5 {
		case 0:
			var b telemetryv1.LogBatch
			if proto.Unmarshal(data, &b) == nil && ValidateTelemetryMessage(&b, telNow) == nil {
				if b.Count == 0 || b.Count > MaxLogRowsPerBatch || len(b.Sealed) == 0 || len(b.Nonce) != 0 {
					t.Fatalf("a log batch passed with count %d, %d sealed bytes and %d nonce bytes", b.Count, len(b.Sealed), len(b.Nonce))
				}
			}
		case 1:
			var b telemetryv1.CountersBatch
			if proto.Unmarshal(data, &b) == nil && ValidateTelemetryMessage(&b, telNow) == nil {
				n := 0
				for _, set := range []bool{len(b.Free) != 0, len(b.Sealed) != 0, b.Lost} {
					if set {
						n++
					}
				}
				if n != 1 {
					t.Fatalf("a counters batch passed with %d parts", n)
				}
			}
		case 2:
			var b telemetryv1.ActivityBatch
			if proto.Unmarshal(data, &b) == nil {
				_ = ValidateTelemetryMessage(&b, telNow)
			}
		case 3:
			var r telemetryv1.CounterRows
			if proto.Unmarshal(data, &r) == nil {
				_ = ValidateCounterRows(&r, CounterWindowShort)
			}
		case 4:
			var r telemetryv1.LogRow
			if proto.Unmarshal(data, &r) == nil && ValidateLogRow(&r, telNow) == nil {
				_ = LogRowCost(&r)
			}
		}
	})
}

// FuzzValidateDomainTest covers the two messages of a Domain Test: the hub's order, which the node
// judges, and the node's answer, which the hub stores and a page shows.
func FuzzValidateDomainTest(f *testing.F) {
	for which, m := range []proto.Message{goodDomainTest(), goodResult()} {
		b, err := proto.Marshal(m)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(which), b)
	}
	f.Fuzz(func(t *testing.T, which uint8, data []byte) {
		if which%2 == 0 {
			var m hubv1.DomainTest
			if proto.Unmarshal(data, &m) == nil && ValidateDomainTest(&m) == nil {
				if len(m.TestId) != 16 || len(m.EndpointId) != 16 {
					t.Fatalf("a test passed with ids of %d and %d bytes", len(m.TestId), len(m.EndpointId))
				}
			}
			return
		}
		var r hubv1.DomainTestResult
		if proto.Unmarshal(data, &r) == nil && ValidateDomainTestResult(&r) == nil {
			if proto.Size(&r) > MaxDomainTestResult || (r.Error != "" && len(r.Answers)+len(r.Trace) != 0) {
				t.Fatalf("a result of %d bytes passed with error %q", proto.Size(&r), r.Error)
			}
		}
	})
}
