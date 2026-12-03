package spool

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
)

// This test writes vectors/spool-seal.json. HPKE picks a fresh ephemeral key for every seal, so
// the bytes of a batch cannot be rebuilt at test time and compared: the file holds batches that
// were sealed once, under a fixed key, and the runner of the vectors package opens them. A change
// of the format, the info strings, the header binding or a bound shows as a failed case in the
// Panel and in the Node alike. CTRLZ_WRITE_VECTORS=1 go test ./spool -run TestWriteSpoolVectors
// writes the file, and the output is committed with its CHECKSUMS. Without the variable the test
// does not skip (a skip in CI is a failure unless it is on the by-design list, and this is a check
// worth running): it builds every case again and compares all but the random bytes (enc and
// sealed) with the committed file, so a case added, removed or reworded here without a rewrite of
// the file fails, and so does a file edited by hand.

type vecCase struct {
	ID          string    `json:"id"`
	Why         string    `json:"why"`
	Op          string    `json:"op"`
	Key         string    `json:"key"`
	BatchID     uint64    `json:"batch_id"`
	Count       uint32    `json:"count"`
	BucketStart int64     `json:"bucket_start"`
	Window      uint32    `json:"window"`
	Enc         string    `json:"enc"`
	Sealed      string    `json:"sealed"`
	Expect      vecExpect `json:"expect"`
}

type vecExpect struct {
	Rows          []string `json:"rows,omitempty"`
	Error         bool     `json:"error,omitempty"`
	ErrorContains string   `json:"error_contains,omitempty"`
}

// The private key of the vectors: 1 to 32. It is a test key and is the only one the files carry.
func vectorKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i + 1)
	}
	return k
}

// head2 is the first two bytes of an id, as hex, and fewer for an id that is shorter.
func head2(b []byte) string {
	if len(b) > 2 {
		b = b[:2]
	}
	return hex.EncodeToString(b)
}

func logText(r *telemetryv1.LogRow) string {
	return fmt.Sprintf("ts=%d ep=%s qname=%s qtype=%d ref=%s", r.Ts, head2(r.EndpointId), hex.EncodeToString(r.QnameWire), r.Qtype, r.DecisionRef)
}

func counterText(c *telemetryv1.Counter) string {
	return fmt.Sprintf("counter ep=%s client=%d protocol=%d action=%d refusal=%d count=%d", head2(c.EndpointId), len(c.ClientId), c.Protocol, c.Action, c.Refusal, c.Count)
}

func categoryText(c *telemetryv1.CategoryCounter) string {
	return fmt.Sprintf("category ep=%s action=%d cat=%d count=%d", head2(c.EndpointId), c.Action, c.TrafficCat, c.Count)
}

func TestWriteSpoolVectors(t *testing.T) {
	priv := vectorKey()
	pub, err := PublicKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSealer(pub)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	otherPriv := bytes.Repeat([]byte{9}, 32)
	otherPub, _ := PublicKey(otherPriv)
	other, _ := NewSealer(otherPub)
	defer other.Close()

	var cases []vecCase
	add := func(c vecCase) {
		c.ID = fmt.Sprintf("ss-%03d", len(cases)+1)
		c.Key = hex.EncodeToString(priv)
		cases = append(cases, c)
	}
	errOpen, errFrame, errShape := "the batch does not open", "compressed frame is bad or too large", "plaintext has a shape"

	row := func(i int, ref string) *telemetryv1.LogRow {
		return &telemetryv1.LogRow{Ts: int64(1_800_000_000 + i), EndpointId: bytes.Repeat([]byte{byte(1 + i)}, 16), QnameWire: []byte("\x03www\x07example\x03com\x00"),
			Qtype: 1, Protocol: commonv1.Protocol_PROTOCOL_DOH, Action: commonv1.Action_ACTION_BLOCK, DecisionStage: commonv1.Stage_STAGE_RULE, DecisionRef: []byte(ref)}
	}
	goodLogs := func(why string, id uint64, rows []*telemetryv1.LogRow) {
		b, err := s.SealLogs(id, rows)
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		for _, r := range rows {
			want = append(want, logText(r))
		}
		add(vecCase{Why: why, Op: "open_logs", BatchID: id, Count: b.Count, Enc: hex.EncodeToString(b.EphemeralPub), Sealed: hex.EncodeToString(b.Sealed), Expect: vecExpect{Rows: want}})
	}
	// logsFrom seals a plaintext that SealLogs would never write, under the header it names.
	logsFrom := func(why string, id uint64, count uint32, plain []byte, hdrCount uint32, e vecExpect) {
		enc, sealed, err := s.seal(InfoLogs, logAAD(id, count), plain)
		if err != nil {
			t.Fatal(err)
		}
		add(vecCase{Why: why, Op: "open_logs", BatchID: id, Count: hdrCount, Enc: hex.EncodeToString(enc), Sealed: hex.EncodeToString(sealed), Expect: e})
	}
	fail := func(c string) vecExpect { return vecExpect{Error: true, ErrorContains: c} }

	goodLogs("One row", 1, []*telemetryv1.LogRow{row(0, "default")})
	goodLogs("Three rows, three references", 2, []*telemetryv1.LogRow{row(0, "rule:00112233445566778899aabbccddeeff"), row(1, "service:20"), row(2, "")})
	// A row of exactly 2048 encoded bytes, the largest the walk takes: the reference is padded.
	big := row(0, "")
	for n := 1; ; n++ {
		big.DecisionRef = bytes.Repeat([]byte{'a'}, n)
		if sz := len(mustMarshal(t, big)); sz >= MaxLogRowBytes {
			if sz != MaxLogRowBytes {
				t.Fatalf("the big row is %d bytes", sz)
			}
			break
		}
	}
	rowBytes := mustMarshal(t, big)
	logsFrom("A row of exactly 2048 bytes: the walk takes it (the validator of the hub judges its content)", 3, 1, field(1, rowBytes), 1, vecExpect{Rows: []string{logText(big)}})

	// The header is what the ciphertext is bound to.
	good, _ := s.SealLogs(42, []*telemetryv1.LogRow{row(0, "default"), row(1, "default")})
	g := func(why string, mut func(*vecCase)) {
		c := vecCase{Why: why, Op: "open_logs", BatchID: 42, Count: 2, Enc: hex.EncodeToString(good.EphemeralPub), Sealed: hex.EncodeToString(good.Sealed), Expect: fail(errOpen)}
		mut(&c)
		add(c)
	}
	g("The batch id of the header is not the one it was sealed with", func(c *vecCase) { c.BatchID = 43 })
	g("The count of the header is not the one it was sealed with (wrong AAD)", func(c *vecCase) { c.Count = 3 })
	g("A count of 1 for two rows: the same refusal, the node cannot understate a count", func(c *vecCase) { c.Count = 1 })
	g("One byte cut from the sealed bytes", func(c *vecCase) { c.Sealed = c.Sealed[:len(c.Sealed)-2] })
	g("One bit flipped in the middle", func(c *vecCase) {
		b, _ := hex.DecodeString(c.Sealed)
		b[len(b)/2] ^= 1
		c.Sealed = hex.EncodeToString(b)
	})
	g("The ephemeral key of another batch", func(c *vecCase) {
		o, _ := s.SealLogs(42, []*telemetryv1.LogRow{row(0, "x")})
		c.Enc = hex.EncodeToString(o.EphemeralPub)
	})
	g("A key of 31 bytes", func(c *vecCase) { c.Enc = c.Enc[:62] })
	ob, _ := other.SealLogs(42, []*telemetryv1.LogRow{row(0, "default"), row(1, "default")})
	g("Sealed to another public key: the hub's key does not open it", func(c *vecCase) {
		c.Enc, c.Sealed = hex.EncodeToString(ob.EphemeralPub), hex.EncodeToString(ob.Sealed)
	})
	// The wrong purpose: sealed with the counters info under the logs header.
	encC, sealedC, _ := s.seal(InfoCounters, logAAD(7, 1), field(1, rowBytes))
	add(vecCase{Why: "Sealed with the counters info: a batch does not open for another purpose under the same key", Op: "open_logs", BatchID: 7, Count: 1,
		Enc: hex.EncodeToString(encC), Sealed: hex.EncodeToString(sealedC), Expect: fail(errOpen)})

	// What the opener refuses after it has decrypted.
	logsFrom("A zstd frame that decodes to 4 MiB and one byte", 8, 1, make([]byte, MaxPlaintext+1), 1, fail(errFrame))
	logsFrom("A zstd bomb of 32 MiB that is a few bytes sealed", 9, 1, make([]byte, 32<<20), 1, fail(errFrame))
	encZ, sealedZ, _ := s.sealFrame(InfoLogs, logAAD(10, 1), []byte("this is not a zstd frame"))
	add(vecCase{Why: "Sealed bytes that are not a zstd frame", Op: "open_logs", BatchID: 10, Count: 1, Enc: hex.EncodeToString(encZ), Sealed: hex.EncodeToString(sealedZ), Expect: fail(errFrame)})
	logsFrom("A field other than rows (field 2)", 11, 1, append(field(1, rowBytes), field(2, rowBytes)...), 1, fail(errShape))
	logsFrom("Rows as a varint, not a length-delimited field", 12, 1, []byte{0x08, 0x01}, 1, fail(errShape))
	logsFrom("A row of 2049 bytes, one over the walk's bound", 13, 1, field(1, make([]byte, MaxLogRowBytes+1)), 1, fail(errShape))
	logsFrom("Two rows in the plaintext and a count of 1 in the header, sealed under that header", 14, 1, append(field(1, rowBytes), field(1, rowBytes)...), 1, fail("the batch says 1 rows and holds 2"))
	logsFrom("One row in the plaintext and a count of 2 in the header", 15, 2, field(1, rowBytes), 2, fail("the batch says 2 rows and holds 1"))
	logsFrom("A length that runs past the end of the plaintext", 16, 1, []byte{0x0a, 0x7f}, 1, fail(errShape))
	logsFrom("A bad tag", 17, 1, []byte{0x80}, 1, fail(errShape))
	logsFrom("Field number 0", 18, 1, []byte{0x02, 0x00}, 1, fail(errShape))
	empty := field(1, nil)
	logsFrom("20,001 empty rows under a header of 20,000: the walk's own bound", 20, MaxItems, bytes.Repeat(empty, MaxItems+1), MaxItems, fail("more than 20000 items"))
	logsFrom("Two million empty rows in 4 MB of plaintext", 21, MaxItems, bytes.Repeat(empty, 2_000_000), MaxItems, fail("more than 20000 items"))

	// Counters.
	rows := &telemetryv1.CounterRows{
		Counters: []*telemetryv1.Counter{
			{EndpointId: bytes.Repeat([]byte{1}, 16), ClientId: bytes.Repeat([]byte{2}, 16), ProfileId: bytes.Repeat([]byte{3}, 16), Protocol: commonv1.Protocol_PROTOCOL_DOT, Action: commonv1.Action_ACTION_BLOCK, Count: 5},
			{EndpointId: bytes.Repeat([]byte{1}, 16), Protocol: commonv1.Protocol_PROTOCOL_UDP, Refusal: telemetryv1.RefusalReason_REFUSAL_REASON_NOT_AUTHORIZED, Count: 2},
		},
		Categories: []*telemetryv1.CategoryCounter{{EndpointId: bytes.Repeat([]byte{1}, 16), ProfileId: bytes.Repeat([]byte{3}, 16), Action: commonv1.Action_ACTION_BYPASS, TrafficCat: 7, Count: 4}},
	}
	wantRows := func(r *telemetryv1.CounterRows) []string {
		var out []string
		for _, c := range r.Counters {
			out = append(out, counterText(c))
		}
		for _, c := range r.Categories {
			out = append(out, categoryText(c))
		}
		return out
	}
	const bucket = 1_800_000_000
	cb, err := s.SealCounters(5, bucket, 300, rows)
	if err != nil {
		t.Fatal(err)
	}
	addC := func(why string, b *telemetryv1.CountersBatch, e vecExpect) {
		add(vecCase{Why: why, Op: "open_counters", BatchID: b.BatchId, BucketStart: b.BucketStart, Window: b.Window, Enc: hex.EncodeToString(b.EphemeralPub), Sealed: hex.EncodeToString(b.Sealed), Expect: e})
	}
	addC("A counters batch: two counters, one of them a refusal, and a category", cb, vecExpect{Rows: wantRows(rows)})
	cb2, _ := s.SealCounters(6, bucket, 1800, rows)
	addC("The same items in a window of 30 minutes", cb2, vecExpect{Rows: wantRows(rows)})
	gc := func(why string, mut func(*telemetryv1.CountersBatch), e vecExpect) {
		x := proto.Clone(cb).(*telemetryv1.CountersBatch)
		mut(x)
		addC(why, x, e)
	}
	gc("The batch id of the header is not the one it was sealed with", func(x *telemetryv1.CountersBatch) { x.BatchId++ }, fail(errOpen))
	gc("The bucket of the header is not the one it was sealed with", func(x *telemetryv1.CountersBatch) { x.BucketStart += 300 }, fail(errOpen))
	gc("The window of the header is not the one it was sealed with", func(x *telemetryv1.CountersBatch) { x.Window = 1800 }, fail(errOpen))
	gc("A window of 10 minutes is refused before anything is opened", func(x *telemetryv1.CountersBatch) { x.Window = 600 }, fail(errShape))
	gc("One bit flipped in the middle", func(x *telemetryv1.CountersBatch) { x.Sealed[len(x.Sealed)/2] ^= 1 }, fail(errOpen))
	// A counters batch under the logs info: the wrong purpose.
	encL, sealedL, _ := s.seal(InfoLogs, counterAAD(5, bucket, 300), mustMarshal(t, rows))
	addC("Sealed with the logs info and the counters header", &telemetryv1.CountersBatch{BatchId: 5, BucketStart: bucket, Window: 300, EphemeralPub: encL, Sealed: sealedL}, fail(errOpen))
	cfrom := func(why string, plain []byte, e vecExpect) {
		id := uint64(100 + len(cases))
		enc, sealed, err := s.seal(InfoCounters, counterAAD(id, bucket, 300), plain)
		if err != nil {
			t.Fatal(err)
		}
		addC(why, &telemetryv1.CountersBatch{BatchId: id, BucketStart: bucket, Window: 300, EphemeralPub: enc, Sealed: sealed}, e)
	}
	c1 := &telemetryv1.Counter{EndpointId: bytes.Repeat([]byte{1}, 16), Protocol: commonv1.Protocol_PROTOCOL_UDP, Action: commonv1.Action_ACTION_BLOCK, Count: 1}
	cg := &telemetryv1.CategoryCounter{EndpointId: bytes.Repeat([]byte{1}, 16), Action: commonv1.Action_ACTION_BLOCK, TrafficCat: 3, Count: 1}
	cfrom("A counter and a category, one item each", append(field(1, mustMarshal(t, c1)), field(2, mustMarshal(t, cg))...), vecExpect{Rows: []string{counterText(c1), categoryText(cg)}})
	cfrom("An item of 129 bytes, one over the bound", field(1, make([]byte, MaxCounterItemBytes+1)), fail(errShape))
	cfrom("A field 3", field(3, mustMarshal(t, c1)), fail(errShape))
	cfrom("The same counter twice: two items with one key", append(field(1, mustMarshal(t, c1)), field(1, mustMarshal(t, c1))...), fail("two counters with one key"))
	cfrom("The same category twice", append(field(2, mustMarshal(t, cg)), field(2, mustMarshal(t, cg))...), fail("two category counters with one key"))
	noAction := proto.Clone(c1).(*telemetryv1.Counter)
	noAction.Action = 0
	cfrom("A counter with neither an action nor a refusal", field(1, mustMarshal(t, noAction)), fail("exactly one of action and refusal"))
	zero := proto.Clone(c1).(*telemetryv1.Counter)
	zero.Count = 0
	cfrom("A counter with a count of 0 (a zero count is not on the wire, so this is a counter that holds nothing)", field(1, mustMarshal(t, zero)), fail("count 0"))
	cfrom("A counter that does not decode", field(1, []byte{0x08}), fail("does not decode"))
	huge := proto.Clone(c1).(*telemetryv1.Counter)
	huge.Count = 300_000_001
	cfrom("A count one over the ceiling of 5 minutes (1,000,000 a second)", field(1, mustMarshal(t, huge)), fail("want 1 to 300000000"))
	cfrom("20,001 empty items", bytes.Repeat(field(1, nil), MaxItems+1), fail("more than 20000 items"))
	cfrom("A plaintext of 4 MiB and a byte", make([]byte, MaxPlaintext+1), fail(errFrame))

	var sb strings.Builder
	sb.WriteString("{\n  \"format\": 1,\n  \"group\": \"spool-seal\",\n  \"fixture\": \"\",\n  \"cases\": [\n")
	for i, c := range cases {
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		sb.WriteString("    " + string(b))
		if i < len(cases)-1 {
			sb.WriteByte(',')
		}
		sb.WriteByte('\n')
	}
	sb.WriteString("  ]\n}\n")
	if os.Getenv("CTRLZ_WRITE_VECTORS") != "" {
		if err := os.WriteFile(vectorFile, []byte(sb.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	checkAgainstFile(t, cases)
}

const vectorFile = "../vectors/spool-seal.json"

// checkAgainstFile compares the cases built above with the committed file. The ephemeral key and
// the sealed bytes differ on every run, so they are blanked on both sides; everything a runner reads
// besides them (the header, the key, the expected rows or error) must be equal.
func checkAgainstFile(t *testing.T, built []vecCase) {
	t.Helper()
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatalf("%v (CTRLZ_WRITE_VECTORS=1 writes it)", err)
	}
	var file struct {
		Cases []vecCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("%s does not parse: %v", vectorFile, err)
	}
	blank := func(c vecCase) vecCase { c.Enc, c.Sealed = "", ""; return c }
	if len(file.Cases) != len(built) {
		t.Fatalf("%s holds %d cases and the generator builds %d: run it with CTRLZ_WRITE_VECTORS=1", vectorFile, len(file.Cases), len(built))
	}
	for i := range built {
		if !reflect.DeepEqual(blank(file.Cases[i]), blank(built[i])) {
			t.Errorf("case %s of %s differs from the generator (run it with CTRLZ_WRITE_VECTORS=1): file %+v, built %+v",
				built[i].ID, vectorFile, blank(file.Cases[i]), blank(built[i]))
		}
		if file.Cases[i].Enc == "" || file.Cases[i].Sealed == "" {
			t.Errorf("case %s of %s has no sealed bytes", built[i].ID, vectorFile)
		}
	}
}

func mustMarshal(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
