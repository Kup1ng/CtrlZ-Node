package wire

import (
	"errors"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

// Limits of the telemetry streams (UploadLogs, UploadCounters, ReportActivity).
// The sizes are provisional until the P5 load test (D31).
const (
	// MaxSpoolAge is how far behind the receiver's clock a telemetry time may
	// be. The contract names no spool lifetime, and a node that was cut off
	// flushes its spool when it reconnects, so the bound must not be shorter
	// than the time a node can be offline with data worth keeping. The longest
	// period the plan names for keeping raw rows is the 30-day retention option
	// (T-290), and a row older than that is expired the moment it arrives, so
	// 30 days is the longest age anyone could want. A shorter bound would drop
	// real data after an outage; a longer one only admits rows no tenant can
	// see. Future times keep the five-minute skew of the other observations.
	MaxSpoolAge = 30 * 24 * 3600

	// MaxLogRowsPerBatch and MaxSealedLogBatch are the P5 numbers (p5-analytics 3.2
	// item 4, D31): a sealed batch fits gRPC's default 4 MiB receive limit with room, and
	// a batch of rows the hub opens is bounded in rows as well as in bytes.
	MaxLogRowsPerBatch = 20_000
	MaxSealedLogBatch  = 2 << 20
	// MaxLogChainBytes bounds the names of cname_chain together, in wire bytes.
	MaxLogChainBytes = 1024
	// MaxCounterRowItems bounds the counters and categories of one CounterRows together,
	// and MaxSealedCounters the sealed bytes of a CountersBatch (p5-analytics 3.2 item 3).
	MaxCounterRowItems = 20_000
	MaxSealedCounters  = 2 << 20
	// The two lengths of a counter window, in seconds: 5 minutes, and 30 minutes once more
	// than six windows wait in a node's spool (p5-analytics 4.3).
	CounterWindowShort = 300
	CounterWindowLong  = 1800
	// MaxLostAge is how old a lost window may be: the 30 days a node keeps files and five
	// more, so a lost marker outlives the files it stands for (p5-analytics 4.5).
	MaxLostAge = 35 * 24 * 3600
	// MaxDroppedEndpoints bounds ActivityBatch.dropped_endpoints.
	MaxDroppedEndpoints  = 20_000
	MaxActivityPerBatch  = 1 << 20
	logEphemeralKeyBytes = 32 // X25519 public key (the HPKE enc of DHKEM(X25519))

	// MaxDecisionRefBytes bounds decision_ref by its text form: a kind name and a
	// short id (rule: plus a 16-byte id in hex is the longest, 37 bytes), or
	// degraded. It is text, not an id, so it has no fixed width.
	MaxDecisionRefBytes = 64

	// MaxCNAMEChain bounds cname_chain: the qname and the CNAME walk's 32 hops
	// (contract 5.10). A test in the vectors package ties it to the evaluator.
	MaxCNAMEChain = 33
)

// saneSpooledAt reports whether t is a plausible time for a record that may
// have waited in a node's spool: not before now-MaxSpoolAge, not after the
// usual skew ahead of now. Negative values are below the lower bound.
func saneSpooledAt(w, field string, t, now int64) error {
	if t < now-MaxSpoolAge || t > now+MaxObservationSkew {
		return bad(reason.BadEnum, w, "%s %d against the receiver's %d", field, t, now)
	}
	return nil
}

// ValidateLogBatch checks the header of a log batch. Its rows are sealed to the
// hub key, so they can be checked only after the hub opens them (ValidateLogRow
// on each); what can be refused before that is a malformed envelope.
func ValidateLogBatch(b *telemetryv1.LogBatch) error {
	const w = "log_batch"
	if b == nil {
		return bad(reason.BadSection, w, "missing")
	}
	if b.Count == 0 || b.Count > MaxLogRowsPerBatch {
		return bad(reason.SizeCap, w, "count %d", b.Count)
	}
	if err := lenIs(w, "ephemeral_pub", b.EphemeralPub, logEphemeralKeyBytes); err != nil {
		return err
	}
	// HPKE derives its nonce from the key schedule and the sequence number, so a
	// field that carried one would be a second place to be wrong (p5-analytics 3.2
	// item 4). The P4 validator wanted 12 or 24 bytes, but no node ever sent a batch.
	if len(b.Nonce) != 0 {
		return bad(reason.BadSection, w, "nonce is %d bytes, want none", len(b.Nonce))
	}
	if len(b.Sealed) == 0 || len(b.Sealed) > MaxSealedLogBatch {
		return bad(reason.SizeCap, w, "sealed is %d bytes", len(b.Sealed))
	}
	return nil
}

// ValidateLogRow checks one telemetry row at the hub, after the batch it came
// in was opened. now is the hub's clock in Unix seconds.
func ValidateLogRow(r *telemetryv1.LogRow, now int64) error {
	const w = "log_row"
	if r == nil {
		return bad(reason.BadSection, w, "missing")
	}
	if err := saneSpooledAt(w, "ts", r.Ts, now); err != nil {
		return err
	}
	if err := lenIs(w, "endpoint_id", r.EndpointId, 16); err != nil {
		return err
	}
	// Absent is allowed: an Endpoint in degraded mode has no profile, a query
	// names no client, and a row outside any window has no window id. A present
	// id has one width, so a fixed-width column never meets a value it cannot
	// hold or a join cannot match.
	for _, f := range []struct {
		name string
		b    []byte
	}{{"client_id", r.ClientId}, {"profile_id", r.ProfileId}, {"profile2_id", r.Profile2Id}, {"schedule_window_id", r.ScheduleWindowId}} {
		if len(f.b) != 0 {
			if err := lenIs(w, f.name, f.b, 16); err != nil {
				return err
			}
		}
	}
	if len(r.DecisionRef) > MaxDecisionRefBytes {
		return bad(reason.SizeCap, w, "decision_ref is %d bytes, at most %d", len(r.DecisionRef), MaxDecisionRefBytes)
	}
	// One grammar for the text, so the table never holds two spellings of a reference.
	if _, err := ParseDecisionRef(string(r.DecisionRef)); err != nil {
		return err
	}
	if r.TrafficCat > 0xFFFF {
		return bad(reason.BadEnum, w, "traffic_cat %d", r.TrafficCat)
	}
	if r.Location > 0xFFFF {
		return bad(reason.BadEnum, w, "location %d", r.Location)
	}
	if _, err := names.FromCanonicalWire(r.QnameWire); err != nil {
		return bad(reason.BadName, w, "qname_wire: %v", err)
	}
	if r.Qtype > 0xFFFF || r.Rcode > 0xFFFF {
		return bad(reason.BadEnum, w, "qtype or rcode out of range")
	}
	if !validProtocol(r.Protocol) {
		return bad(reason.BadEnum, w, "protocol %d", r.Protocol)
	}
	if r.Action < commonv1.Action_ACTION_BLOCK || r.Action > commonv1.Action_ACTION_REDIRECT {
		return bad(reason.BadEnum, w, "action %d", r.Action)
	}
	if r.DecisionStage < commonv1.Stage_STAGE_RULE || r.DecisionStage > commonv1.Stage_STAGE_SOFT_DISABLED {
		return bad(reason.BadEnum, w, "decision_stage %d", r.DecisionStage)
	}
	if len(r.SourceIp) != 0 && !validIP(r.SourceIp) {
		return bad(reason.BadSection, w, "source_ip length")
	}
	for _, c := range []string{r.SourceCountry, r.AnswerCountry} {
		if len(c) != 0 && !twoASCIILetters(c) {
			return bad(reason.BadSection, w, "country must be two letters")
		}
	}
	if len(r.CnameChain) > MaxCNAMEChain {
		return bad(reason.SizeCap, w, "cname_chain has %d names, at most %d", len(r.CnameChain), MaxCNAMEChain)
	}
	chainBytes := 0
	for _, c := range r.CnameChain {
		if _, err := names.FromCanonicalWire(c); err != nil {
			return bad(reason.BadName, w, "cname_chain: %v", err)
		}
		chainBytes += len(c)
	}
	// 33 names of up to 255 bytes would be 8 KiB of one row; the recorder cuts the chain at
	// a whole name inside this bound (p5-analytics 4.2), so an honest row is never over it.
	if chainBytes > MaxLogChainBytes {
		return bad(reason.SizeCap, w, "cname_chain is %d wire bytes, at most %d", chainBytes, MaxLogChainBytes)
	}
	return nil
}

// LogRowCost is the cost of a row in every row budget of the node and the hub
// (p5-analytics 3.2 item 4, 4.3, 5.4): one, plus one for each whole 256 bytes of its
// encoded form. So a budget counted in this unit bounds bytes as well as rows, and a row
// of long names is not the cheapest way to fill a day's ceiling.
func LogRowCost(r *telemetryv1.LogRow) int {
	return 1 + proto.Size(r)/256
}

// twoASCIILetters is the shape of a country code. Length alone would let
// control bytes and invalid UTF-8 into a text column.
func twoASCIILetters(c string) bool {
	if len(c) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		if b := c[i] | 0x20; b < 'a' || b > 'z' {
			return false
		}
	}
	return true
}

// ValidateCountersBatch checks the envelope of a counters batch. Exactly one of its
// three parts is present: the free counts of P4 (5.2a), a sealed CounterRows, or a lost
// window. A sealed or lost batch names its window, 300 or 1800 seconds, and a bucket_start
// that is a multiple of it. The content of a sealed batch is judged by ValidateCounterRows
// after the hub opens it, and the free part by ValidateFreeCounters.
func ValidateCountersBatch(b *telemetryv1.CountersBatch, now int64) error {
	const w = "counters_batch"
	if b == nil {
		return bad(reason.BadSection, w, "missing")
	}
	parts := 0
	if len(b.Free) != 0 {
		parts++
	}
	if len(b.Sealed) != 0 {
		parts++
	}
	if b.Lost {
		parts++
	}
	if parts != 1 {
		return bad(reason.BadSection, w, "has %d of free, sealed and lost, want exactly one", parts)
	}
	switch {
	case len(b.Free) != 0:
		// The free part is judged by ValidateFreeCounters, not here: the hub drops a bad
		// free part and goes on (5.2a). A free batch has no window and no key.
		if b.Window != 0 || len(b.EphemeralPub) != 0 {
			return bad(reason.BadSection, w, "a free batch has a window or a key")
		}
		return saneSpooledAt(w, "bucket_start", b.BucketStart, now)
	case len(b.Sealed) != 0:
		if err := validCounterWindow(w, b); err != nil {
			return err
		}
		if err := saneSpooledAt(w, "bucket_start", b.BucketStart, now); err != nil {
			return err
		}
		if err := lenIs(w, "ephemeral_pub", b.EphemeralPub, logEphemeralKeyBytes); err != nil {
			return err
		}
		if len(b.Sealed) > MaxSealedCounters {
			return bad(reason.SizeCap, w, "sealed is %d bytes, at most %d", len(b.Sealed), MaxSealedCounters)
		}
		return nil
	}
	// Lost: it names a time and nothing else, so it carries no key. It may be older than a
	// sealed batch, because the marker of a window outlives the file it stands for.
	if err := validCounterWindow(w, b); err != nil {
		return err
	}
	if len(b.EphemeralPub) != 0 {
		return bad(reason.BadSection, w, "a lost batch has a key")
	}
	if b.BucketStart < now-MaxLostAge || b.BucketStart > now+MaxObservationSkew {
		return bad(reason.BadEnum, w, "lost bucket_start %d against the receiver's %d", b.BucketStart, now)
	}
	return nil
}

func validCounterWindow(w string, b *telemetryv1.CountersBatch) error {
	if b.Window != CounterWindowShort && b.Window != CounterWindowLong {
		return bad(reason.BadEnum, w, "window %d, want %d or %d", b.Window, CounterWindowShort, CounterWindowLong)
	}
	if b.BucketStart < 0 || b.BucketStart%int64(b.Window) != 0 {
		return bad(reason.BadEnum, w, "bucket_start %d is not a multiple of the window %d", b.BucketStart, b.Window)
	}
	return nil
}

// CounterRowsCheck judges the items of a CounterRows one at a time, with the state the rules
// need across items: the keys seen (two items with one key are refused) and the running sums.
// shared/spool runs it over a sealed batch without ever holding the decoded message, and
// ValidateCounterRows runs it over a message that is already whole, so the two cannot
// disagree.
type CounterRowsCheck struct {
	ceiling uint64
	items   int
	sumC    uint64
	sumG    uint64
	seenC   map[counterKey]struct{}
	seenG   map[categoryKey]struct{}
}

type counterKey struct {
	ep, client, p1, p2 string
	proto              commonv1.Protocol
	action             commonv1.Action
	refusal            telemetryv1.RefusalReason
}

type categoryKey struct {
	ep, p1, p2 string
	action     commonv1.Action
	cat        uint32
}

// NewCounterRowsCheck starts a check for a batch of the given window in seconds, 300 or 1800.
func NewCounterRowsCheck(window uint32) (*CounterRowsCheck, error) {
	if window != CounterWindowShort && window != CounterWindowLong {
		return nil, bad(reason.BadEnum, "counter_rows", "window %d", window)
	}
	return &CounterRowsCheck{
		ceiling: uint64(MaxHeartbeatQPS) * uint64(window),
		seenC:   map[counterKey]struct{}{}, seenG: map[categoryKey]struct{}{},
	}, nil
}

func optID16(w, field string, b []byte) error {
	if len(b) != 0 {
		return lenIs(w, field, b, 16)
	}
	return nil
}

func (k *CounterRowsCheck) item(w string) error {
	if k.items++; k.items > MaxCounterRowItems {
		return bad(reason.SizeCap, w, "more than %d items", MaxCounterRowItems)
	}
	return nil
}

// Counter checks one Counter item.
func (k *CounterRowsCheck) Counter(c *telemetryv1.Counter) error {
	const w = "counter_rows"
	if c == nil {
		return bad(reason.BadSection, w, "empty counter")
	}
	if err := k.item(w); err != nil {
		return err
	}
	if err := lenIs(w, "endpoint_id", c.EndpointId, 16); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		b    []byte
	}{{"client_id", c.ClientId}, {"profile_id", c.ProfileId}, {"profile2_id", c.Profile2Id}} {
		if err := optID16(w, f.name, f.b); err != nil {
			return err
		}
	}
	if !validProtocol(c.Protocol) {
		return bad(reason.BadEnum, w, "protocol %d", c.Protocol)
	}
	hasAction := c.Action != commonv1.Action_ACTION_UNSPECIFIED
	hasRefusal := c.Refusal != telemetryv1.RefusalReason_REFUSAL_REASON_UNSPECIFIED
	if hasAction == hasRefusal {
		return bad(reason.BadSection, w, "a counter has exactly one of action and refusal")
	}
	if hasAction && (c.Action < commonv1.Action_ACTION_BLOCK || c.Action > commonv1.Action_ACTION_REDIRECT) {
		return bad(reason.BadEnum, w, "action %d", c.Action)
	}
	if hasRefusal && (c.Refusal < telemetryv1.RefusalReason_REFUSAL_REASON_HARD_DISABLED || c.Refusal > telemetryv1.RefusalReason_REFUSAL_REASON_REVOKED) {
		return bad(reason.BadEnum, w, "refusal %d", c.Refusal)
	}
	// Each count is bounded first, so the sum below cannot wrap.
	if c.Count == 0 || c.Count > k.ceiling {
		return bad(reason.BadEnum, w, "count %d, want 1 to %d", c.Count, k.ceiling)
	}
	if k.sumC += c.Count; k.sumC > k.ceiling {
		return bad(reason.SizeCap, w, "the counters add up past %d", k.ceiling)
	}
	key := counterKey{string(c.EndpointId), string(c.ClientId), string(c.ProfileId), string(c.Profile2Id), c.Protocol, c.Action, c.Refusal}
	if _, dup := k.seenC[key]; dup {
		return bad(reason.BadSection, w, "two counters with one key")
	}
	k.seenC[key] = struct{}{}
	return nil
}

// Category checks one CategoryCounter item.
func (k *CounterRowsCheck) Category(c *telemetryv1.CategoryCounter) error {
	const w = "counter_rows"
	if c == nil {
		return bad(reason.BadSection, w, "empty category counter")
	}
	if err := k.item(w); err != nil {
		return err
	}
	if err := lenIs(w, "endpoint_id", c.EndpointId, 16); err != nil {
		return err
	}
	if err := optID16(w, "profile_id", c.ProfileId); err != nil {
		return err
	}
	if err := optID16(w, "profile2_id", c.Profile2Id); err != nil {
		return err
	}
	if c.Action < commonv1.Action_ACTION_BLOCK || c.Action > commonv1.Action_ACTION_REDIRECT {
		return bad(reason.BadEnum, w, "category action %d", c.Action)
	}
	if c.TrafficCat > 0xFFFF {
		return bad(reason.BadEnum, w, "traffic_cat %d", c.TrafficCat)
	}
	if c.Count == 0 || c.Count > k.ceiling {
		return bad(reason.BadEnum, w, "category count %d, want 1 to %d", c.Count, k.ceiling)
	}
	if k.sumG += c.Count; k.sumG > k.ceiling {
		return bad(reason.SizeCap, w, "the category counts add up past %d", k.ceiling)
	}
	key := categoryKey{string(c.EndpointId), string(c.ProfileId), string(c.Profile2Id), c.Action, c.TrafficCat}
	if _, dup := k.seenG[key]; dup {
		return bad(reason.BadSection, w, "two category counters with one key")
	}
	k.seenG[key] = struct{}{}
	return nil
}

// ValidateCounterRows checks the plaintext of a sealed counters batch, all of it before the
// hub uses an item, so one bad item stops the batch and never half of it. window is the
// batch's own, 300 or 1800 seconds.
//
// A count is at least 1, and the counts of each kind together are at most
// MaxHeartbeatQPS x window: a node cannot have answered more queries than that in the
// window, so no sum the hub keeps (5.4) or ClickHouse adds can wrap. Two items with one key
// are refused: the node folds equal keys before it writes, and a repeat would only be a way
// to hide a count from the check above.
func ValidateCounterRows(rows *telemetryv1.CounterRows, window uint32) error {
	if rows == nil {
		return bad(reason.BadSection, "counter_rows", "missing")
	}
	k, err := NewCounterRowsCheck(window)
	if err != nil {
		return err
	}
	for _, c := range rows.Counters {
		if err := k.Counter(c); err != nil {
			return err
		}
	}
	for _, c := range rows.Categories {
		if err := k.Category(c); err != nil {
			return err
		}
	}
	return nil
}

// ValidateAck checks an Ack a node receives. A refused batch was not stored, so it is
// never durable; a refusal outside the enum is a hub from a later contract that the node
// cannot act on.
func ValidateAck(a *telemetryv1.Ack) error {
	const w = "ack"
	if a == nil {
		return bad(reason.BadSection, w, "missing")
	}
	if _, ok := telemetryv1.AckRefusal_name[int32(a.Refused)]; !ok {
		return bad(reason.BadEnum, w, "refused %d", a.Refused)
	}
	if a.Refused != telemetryv1.AckRefusal_ACK_REFUSAL_UNSPECIFIED && a.Durable {
		return bad(reason.BadSection, w, "a refused batch is not durable")
	}
	return nil
}

// ValidateActivityBatch checks an activity heartbeat. It must never carry a
// name, and the only free text, client_label, is held to the client grammar.
//
// An entry names its source by at most one of claim_id (the query came from an
// address with an IP claim) and source_ip_hash (a prefix of the Endpoint's
// authorized list holds the source), so one entry never carries two identities.
// An entry with neither is valid: its source is in no claim and no authorized
// prefix, as with Plain DNS from an address nobody listed (p4-nodes 7.6). A query that names no client sends the
// label "default" (the schema's default client row); an empty label stays
// refused (review L2-F16). now bounds both buckets against the receiver's
// clock: the hub keeps the maximum last_seen over nodes, so a bucket far in
// the future would keep a claim from ever going idle.
func ValidateActivityBatch(b *telemetryv1.ActivityBatch, now int64) error {
	const w = "activity"
	if b == nil {
		return bad(reason.BadSection, w, "missing")
	}
	if len(b.Entries) > MaxActivityPerBatch {
		return bad(reason.SizeCap, w, "%d entries", len(b.Entries))
	}
	// The Endpoints the node dropped activity for (p5-analytics 5.5). Each is an id: the
	// hub looks it up in its own tables and trusts nothing else about it.
	if len(b.DroppedEndpoints) > MaxDroppedEndpoints {
		return bad(reason.SizeCap, w, "%d dropped_endpoints, at most %d", len(b.DroppedEndpoints), MaxDroppedEndpoints)
	}
	for _, id := range b.DroppedEndpoints {
		if err := lenIs(w, "dropped_endpoints item", id, 16); err != nil {
			return err
		}
	}
	for _, a := range b.Entries {
		if err := lenIs(w, "endpoint_id", a.GetEndpointId(), 16); err != nil {
			return err
		}
		switch hasClaim, hasHash := len(a.ClaimId) != 0, len(a.SourceIpHash) != 0; {
		case hasClaim && hasHash:
			return bad(reason.BadSection, w, "both claim_id and source_ip_hash are set; send exactly one")
		case hasClaim:
			if err := lenIs(w, "claim_id", a.ClaimId, 16); err != nil {
				return err
			}
		case hasHash:
			if err := lenIs(w, "source_ip_hash", a.SourceIpHash, 16); err != nil {
				return err
			}
			// Neither: the source is in no claim and in no prefix of the Endpoint's
			// authorized list (p4-nodes 7.6, Activity), so there is nothing to hash. The
			// entry still counts the device as alive.
		}
		// The label becomes a clients row and part of a hostname, so it is the
		// client grammar exactly, and an empty one is refused (review L2-F16).
		if !names.ValidClientLabel(a.ClientLabel) {
			return bad(reason.BadSection, w, "client_label is not a client label")
		}
		if !validProtocol(a.Protocol) {
			return bad(reason.BadEnum, w, "protocol %d", a.Protocol)
		}
		// 5-minute buckets (13).
		if a.FirstSeenBucket%300 != 0 || a.LastSeenBucket%300 != 0 || a.LastSeenBucket < a.FirstSeenBucket {
			return bad(reason.BadEnum, w, "buckets not on 5-minute boundaries or reversed")
		}
		if err := saneSpooledAt(w, "first_seen_bucket", a.FirstSeenBucket, now); err != nil {
			return err
		}
		if err := saneSpooledAt(w, "last_seen_bucket", a.LastSeenBucket, now); err != nil {
			return err
		}
	}
	return nil
}

// ErrFreePartInvalid is what ValidateTelemetryMessage returns, wrapped, for a
// CountersBatch whose own counters are valid but whose free part is not. The
// batch is not wholly bad: the hub drops the free part, counts the drop and
// handles the counters (5.2a).
var ErrFreePartInvalid = errors.New("wire: counters batch has an invalid free part")

type freePartError struct{ cause error }

func (e *freePartError) Error() string        { return "free part: " + e.cause.Error() }
func (e *freePartError) Unwrap() error        { return e.cause }
func (e *freePartError) Is(target error) bool { return target == ErrFreePartInvalid }

// ValidateTelemetryMessage is the door for the upload streams (UploadLogs,
// UploadCounters, ReportActivity), as ValidateNodeMessage is for Control. A
// test lists the client-streaming methods of NodeHub from the descriptor and
// fails on errUnhandledBody, so a new stream without a validator breaks the
// build. LogRows inside a LogBatch are checked with ValidateLogRow after the
// hub opens the batch.
func ValidateTelemetryMessage(m proto.Message, now int64) error {
	switch b := m.(type) {
	case *telemetryv1.LogBatch:
		return ValidateLogBatch(b)
	case *telemetryv1.CountersBatch:
		if err := ValidateCountersBatch(b, now); err != nil {
			return err
		}
		// The door judges the free part too, so a handler that calls only the door
		// cannot add an unchecked FreeCounter into free_dns. The error is typed: a
		// handler that follows 5.2a clears b.Free and handles the rest on
		// errors.Is(err, ErrFreePartInvalid); any other handler refuses the batch,
		// which fails closed.
		if err := ValidateFreeCounters(b, now); err != nil {
			return &freePartError{cause: err}
		}
		return nil
	case *telemetryv1.ActivityBatch:
		return ValidateActivityBatch(b, now)
	}
	return errUnhandledBody
}

// Limits of CountersBatch.free (5.2a, section 12).
const (
	// MaxFreeCounters is every (protocol, outcome, rcode) a node can count in one
	// bucket: 2 protocols x 14 outcomes x 24 rcodes.
	MaxFreeCounters = 2 * 14 * 24
	// MaxFreeRCode is BADCOOKIE, the highest rcode assigned.
	MaxFreeRCode = 23
	// MaxFreeCount is the largest bigint, the column the hub adds into.
	MaxFreeCount = 1<<63 - 1
	// FreeBucketSeconds is the 5-minute bucket of 5.2a, aligned to the clock.
	FreeBucketSeconds = 300
	// MaxFreeAge is how old a free bucket may be: the 25 hours the node's queue
	// holds. Free counters are best effort, so older ones are lost.
	MaxFreeAge = 25 * 3600
	// MaxFreeQPS bounds FreeDns.qps (the CHECK of free_dns_settings has the same
	// bound), and the admin route holds it lower until T-374 measures a ceiling.
	MaxFreeQPS = 50_000
)

// ValidateFreeCounters checks the free part of a CountersBatch (5.2a, section
// 12): no more than MaxFreeCounters items, each a udp or tcp protocol, a defined
// outcome, an rcode up to MaxFreeRCode and a count up to MaxFreeCount, no two items
// with one (protocol, outcome, rcode), and, when there are items, a bucket_start
// that is a multiple of 300 within MaxFreeAge before and five minutes after now.
// It returns nil for a batch with no free part.
//
// The hub drops a free part that fails here, counts the drop and handles the rest
// of the batch as if free were empty, so one bad item stops neither the stream nor
// the other counters.
func ValidateFreeCounters(b *telemetryv1.CountersBatch, now int64) error {
	const w = "free_counters"
	if b == nil || len(b.Free) == 0 {
		return nil
	}
	if len(b.Free) > MaxFreeCounters {
		return bad(reason.SizeCap, w, "%d items", len(b.Free))
	}
	if b.BucketStart%FreeBucketSeconds != 0 {
		return bad(reason.BadEnum, w, "bucket_start %d is not a multiple of %d", b.BucketStart, FreeBucketSeconds)
	}
	if b.BucketStart < now-MaxFreeAge || b.BucketStart > now+MaxObservationSkew {
		return bad(reason.BadEnum, w, "bucket_start %d against the receiver's %d", b.BucketStart, now)
	}
	type key struct {
		p commonv1.Protocol
		o telemetryv1.FreeOutcome
		r uint32
	}
	seen := make(map[key]bool, len(b.Free))
	for _, f := range b.Free {
		// Plain DNS only: the free path is not offered over DoT, DoQ, DoH or DoH3.
		if f.GetProtocol() != commonv1.Protocol_PROTOCOL_UDP && f.GetProtocol() != commonv1.Protocol_PROTOCOL_TCP {
			return bad(reason.BadEnum, w, "protocol %d", f.GetProtocol())
		}
		if f.Outcome == telemetryv1.FreeOutcome_FREE_OUTCOME_UNSPECIFIED {
			return bad(reason.BadEnum, w, "outcome unspecified")
		}
		if _, ok := telemetryv1.FreeOutcome_name[int32(f.Outcome)]; !ok {
			return bad(reason.BadEnum, w, "outcome %d", f.Outcome)
		}
		if f.Rcode > MaxFreeRCode {
			return bad(reason.BadEnum, w, "rcode %d", f.Rcode)
		}
		if f.Count > MaxFreeCount {
			return bad(reason.BadEnum, w, "count %d", f.Count)
		}
		k := key{f.Protocol, f.Outcome, f.Rcode}
		if seen[k] {
			return bad(reason.BadSection, w, "two items with one protocol, outcome and rcode")
		}
		seen[k] = true
	}
	return nil
}
