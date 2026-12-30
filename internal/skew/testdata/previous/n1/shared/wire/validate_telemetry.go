package wire

import (
	"errors"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

const (
	MaxSpoolAge = 30 * 24 * 3600

	MaxLogRowsPerBatch = 20_000
	MaxSealedLogBatch  = 2 << 20

	MaxLogChainBytes = 1024

	MaxCounterRowItems = 20_000
	MaxSealedCounters  = 2 << 20

	CounterWindowShort = 300
	CounterWindowLong  = 1800

	MaxLostAge = 35 * 24 * 3600

	MaxDroppedEndpoints  = 20_000
	MaxActivityPerBatch  = 1 << 20
	logEphemeralKeyBytes = 32

	MaxDecisionRefBytes = 64

	MaxCNAMEChain = 33
)

func saneSpooledAt(w, field string, t, now int64) error {
	if t < now-MaxSpoolAge || t > now+MaxObservationSkew {
		return bad(reason.BadEnum, w, "%s %d against the receiver's %d", field, t, now)
	}
	return nil
}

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

	if len(b.Nonce) != 0 {
		return bad(reason.BadSection, w, "nonce is %d bytes, want none", len(b.Nonce))
	}
	if len(b.Sealed) == 0 || len(b.Sealed) > MaxSealedLogBatch {
		return bad(reason.SizeCap, w, "sealed is %d bytes", len(b.Sealed))
	}
	return nil
}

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

	if chainBytes > MaxLogChainBytes {
		return bad(reason.SizeCap, w, "cname_chain is %d wire bytes, at most %d", chainBytes, MaxLogChainBytes)
	}
	return nil
}

func LogRowCost(r *telemetryv1.LogRow) int {
	return 1 + proto.Size(r)/256
}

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

func ValidateActivityBatch(b *telemetryv1.ActivityBatch, now int64) error {
	const w = "activity"
	if b == nil {
		return bad(reason.BadSection, w, "missing")
	}
	if len(b.Entries) > MaxActivityPerBatch {
		return bad(reason.SizeCap, w, "%d entries", len(b.Entries))
	}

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

		}

		if !names.ValidClientLabel(a.ClientLabel) {
			return bad(reason.BadSection, w, "client_label is not a client label")
		}
		if !validProtocol(a.Protocol) {
			return bad(reason.BadEnum, w, "protocol %d", a.Protocol)
		}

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

var ErrFreePartInvalid = errors.New("wire: counters batch has an invalid free part")

type freePartError struct{ cause error }

func (e *freePartError) Error() string        { return "free part: " + e.cause.Error() }
func (e *freePartError) Unwrap() error        { return e.cause }
func (e *freePartError) Is(target error) bool { return target == ErrFreePartInvalid }

func ValidateTelemetryMessage(m proto.Message, now int64) error {
	switch b := m.(type) {
	case *telemetryv1.LogBatch:
		return ValidateLogBatch(b)
	case *telemetryv1.CountersBatch:
		if err := ValidateCountersBatch(b, now); err != nil {
			return err
		}

		if err := ValidateFreeCounters(b, now); err != nil {
			return &freePartError{cause: err}
		}
		return nil
	case *telemetryv1.ActivityBatch:
		return ValidateActivityBatch(b, now)
	}
	return errUnhandledBody
}

const (
	MaxFreeCounters = 2 * 14 * 24

	MaxFreeRCode = 23

	MaxFreeCount = 1<<63 - 1

	FreeBucketSeconds = 300

	MaxFreeAge = 25 * 3600

	MaxFreeQPS = 50_000
)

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
