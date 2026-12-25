package wire

import (
	"bytes"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"unicode/utf8"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

const (
	MaxBlockTitleChars   = 120
	MaxBlockMessageChars = 2000
	MaxUnblockURLBytes   = 2048
	MaxUnblockNoteChars  = 500
	MaxVersionString     = 64
	MaxHeartbeatItems    = 1 << 16

	MaxHeartbeatFaults = 32
	MaxPeerView        = 64 << 10

	MaxHeartbeatQPS = 1_000_000
	MaxAcmeTokenID  = 64
	MaxApplyMillis  = 3_600_000

	MaxObservationAge  = 3600
	MaxObservationSkew = 300
)

func validText(s string, max int, multiline bool) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > max {
		return false
	}
	for _, r := range s {
		if r < 0x20 && !(multiline && (r == '\n' || r == '\t')) || r == 0x7f {
			return false
		}
	}
	return true
}

func ValidateBlockPage(b *policyv1.BlockPage) error {
	const w = "block_page"
	if b == nil {
		return bad(reason.BadSection, w, "missing")
	}
	if !validText(b.Title, MaxBlockTitleChars, false) {
		return bad(reason.BadSection, w, "title is not valid text of at most %d characters", MaxBlockTitleChars)
	}
	if !validText(b.Message, MaxBlockMessageChars, true) {
		return bad(reason.BadSection, w, "message is not valid text of at most %d characters", MaxBlockMessageChars)
	}
	if len(b.LogoHash) != 0 {
		if err := lenIs(w, "logo_hash", b.LogoHash, 32); err != nil {
			return err
		}
	}
	if err := validateBlockLogo(b.Logo, b.LogoHash); err != nil {
		return err
	}

	if err := lenIs(w, "profile_id", b.ProfileId, 16); err != nil {
		return err
	}
	switch b.UnblockMode {
	case policyv1.UnblockMode_UNBLOCK_MODE_NONE, policyv1.UnblockMode_UNBLOCK_MODE_REQUEST:
		if b.UnblockUrl != "" {
			return bad(reason.BadSection, w, "unblock_url set for a mode that has none")
		}
	case policyv1.UnblockMode_UNBLOCK_MODE_URL:
		if err := validHTTPSURL(b.UnblockUrl); err != nil {
			return bad(reason.BadSection, w, "unblock_url: %v", err)
		}
	default:
		return bad(reason.BadEnum, w, "unblock_mode %d", b.UnblockMode)
	}
	return nil
}

var errURL = errors.New("not an https URL with a host")

var urlAuthority = regexp.MustCompile(`^https://([A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9A-Fa-f:.]+\])(:[0-9]*)?([/?#]|$)`)

func validHTTPSURL(s string) error {
	if s == "" || len(s) > MaxUnblockURLBytes {
		return errURL
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return errURL
		}
	}

	if !urlAuthority.MatchString(s) {
		return errURL
	}
	u, err := url.ParseRequestURI(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Hostname() == "" {
		return errURL
	}
	return nil
}

func validSourceIP(b []byte) bool {
	a, ok := netip.AddrFromSlice(b)
	return ok && !a.Is4In6()
}

func saneObservedAt(w string, t, now int64) error {
	if t < now-MaxObservationAge || t > now+MaxObservationSkew {
		return bad(reason.BadEnum, w, "observed_at %d against the receiver's %d", t, now)
	}
	return nil
}

func ValidateLearnedIP(l *hubv1.LearnedIP, now int64) error {
	const w = "learned_ip"
	if l == nil {
		return bad(reason.BadSection, w, "missing")
	}
	if err := lenIs(w, "endpoint_id", l.EndpointId, 16); err != nil {
		return err
	}
	if !validSourceIP(l.SourceIp) {
		return bad(reason.BadSection, w, "source_ip is not a 4-byte or 16-byte non-mapped address (%d bytes)", len(l.SourceIp))
	}
	if !validProtocol(l.Protocol) {
		return bad(reason.BadEnum, w, "protocol %d", l.Protocol)
	}
	return saneObservedAt(w, l.ObservedAt, now)
}

func ValidateBlockUnblockRequest(r *hubv1.BlockUnblockRequest, now int64) error {
	const w = "block_unblock_request"
	if r == nil {
		return bad(reason.BadSection, w, "missing")
	}
	if err := lenIs(w, "endpoint_id", r.EndpointId, 16); err != nil {
		return err
	}

	if err := lenIs(w, "profile_id", r.ProfileId, 16); err != nil {
		return err
	}
	n, err := names.FromCanonicalWire(r.QnameWire)
	if err != nil {
		return bad(reason.BadName, w, "qname_wire: %v", err)
	}
	if n.IsRoot() {
		return bad(reason.BadName, w, "qname_wire is the root")
	}
	if !validText(r.Message, MaxUnblockNoteChars, true) {
		return bad(reason.BadSection, w, "message is not valid text of at most %d characters", MaxUnblockNoteChars)
	}
	return saneObservedAt(w, r.At, now)
}

func validVersion(s string) bool { return validText(s, MaxVersionString, false) }

func ValidateHeartbeat(h *hubv1.Heartbeat) error {
	const w = "heartbeat"
	if h == nil {
		return bad(reason.BadSection, w, "missing")
	}
	if h.NodeTime < 0 {
		return bad(reason.BadEnum, w, "node_time %d", h.NodeTime)
	}
	for _, v := range []string{h.NodeVersion, h.XrayVersion, h.UnboundVersion} {
		if !validVersion(v) {
			return bad(reason.BadSection, w, "a version string is not valid text of at most %d characters", MaxVersionString)
		}
	}

	if h.BlobMajorMax < 1 || h.BlobMajorMax > 255 {
		return bad(reason.BadEnum, w, "blob_major_max %d", h.BlobMajorMax)
	}
	if h.Qps > MaxHeartbeatQPS || h.CacheHitPermille > 1000 {
		return bad(reason.BadEnum, w, "qps %d or cache_hit_permille %d out of range", h.Qps, h.CacheHitPermille)
	}

	if len(h.Upstreams) > MaxHeartbeatItems || len(h.Locations) > MaxHeartbeatLocations {
		return bad(reason.SizeCap, w, "too many upstreams or locations")
	}

	local := LocalUnboundID()
	locals := 0
	for _, u := range h.Upstreams {
		if err := lenIs(w, "upstream id", u.GetId(), 16); err != nil {
			return err
		}
		if bytes.Equal(u.Id, local[:]) {
			if locals++; locals > 1 {
				return bad(reason.BadSection, w, "the local Unbound is listed twice")
			}
		}
	}
	seen := map[uint32]bool{}
	for _, l := range h.Locations {
		if l.Location > 0xFFFF || seen[l.Location] {
			return bad(reason.BadEnum, w, "location %d repeated or out of range", l.Location)
		}
		seen[l.Location] = true
	}
	if _, err := ValidatePeerView(h.PeerView); err != nil {
		return err
	}
	if err := validateHeartbeatP4b(h); err != nil {
		return err
	}
	return validateHeartbeatP6(h)
}

func ValidateApplyResult(a *hubv1.ApplyResult) error {
	const w = "apply_result"
	if a == nil {
		return bad(reason.BadSection, w, "missing")
	}
	if a.Seq == 0 {
		return bad(reason.BadEnum, w, "seq 0")
	}
	if a.ApplyMs > MaxApplyMillis {
		return bad(reason.BadEnum, w, "apply_ms %d", a.ApplyMs)
	}
	return nil
}

var errUnhandledBody = errors.New("wire: NodeMessage body without a validator")

func ValidateNodeMessage(m *hubv1.NodeMessage, now int64) error {
	if m == nil {
		return bad(reason.BadSection, "node_message", "missing")
	}
	switch b := m.Body.(type) {
	case *hubv1.NodeMessage_Heartbeat:
		return ValidateHeartbeat(b.Heartbeat)
	case *hubv1.NodeMessage_ApplyResult:
		return ValidateApplyResult(b.ApplyResult)
	case *hubv1.NodeMessage_QuarantineReport:
		return ValidateQuarantineReport(b.QuarantineReport)
	case *hubv1.NodeMessage_RevocationAck:
		if b.RevocationAck == nil || b.RevocationAck.RevSeq == 0 {
			return bad(reason.BadEnum, "revocation_ack", "rev_seq 0")
		}
		return nil
	case *hubv1.NodeMessage_AcmeAck:
		if n := len(b.AcmeAck.GetTokenId()); n == 0 || n > MaxAcmeTokenID {
			return bad(reason.BadSection, "acme_ack", "token_id is %d bytes", n)
		}
		return nil
	case *hubv1.NodeMessage_LearnedIp:
		return ValidateLearnedIP(b.LearnedIp, now)
	case *hubv1.NodeMessage_BlockUnblockRequest:
		return ValidateBlockUnblockRequest(b.BlockUnblockRequest, now)
	case *hubv1.NodeMessage_BlockKeyRequest:
		return ValidateBlockKeyRequest(b.BlockKeyRequest)
	case *hubv1.NodeMessage_DomainTestResult:
		return ValidateDomainTestResult(b.DomainTestResult)
	case nil:
		return bad(reason.BadSection, "node_message", "empty body")
	}
	return errUnhandledBody
}
