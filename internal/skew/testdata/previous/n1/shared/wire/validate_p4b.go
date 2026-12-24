package wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"strings"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"
)

const (
	MaxXrayConfigs = 64

	MaxHeartbeatLocations = 2 * MaxXrayConfigs
	MaxXrayFragment       = 32 << 10
	MaxXrayFragments      = 2 << 20
	MaxXrayErrorChars     = 500
	MaxXrayTagChars       = 32
	MaxXrayPriority       = 99

	MaxAcceptedUnknown = 64
	MaxXrayFailedIDs   = 64

	MaxBlockLogo     = 256 << 10
	MaxBlockLogoSide = 1024
	MaxProbeURLBytes = 256
	MaxProbeURLs     = 2

	MaxCertBundlePEM = 64 << 10

	MaxSpoolReport = 1 << 53
)

func validXrayTag(s string) bool {
	if s == "" || len(s) > MaxXrayTagChars {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' && i > 0 {
			continue
		}
		return false
	}
	return true
}

func validProbeURL(s string) bool {
	if s == "" || len(s) > MaxProbeURLBytes {
		return false
	}
	rest := ""
	switch {
	case strings.HasPrefix(s, "http://"):
		rest = s[len("http://"):]
	case strings.HasPrefix(s, "https://"):
		rest = s[len("https://"):]
	default:
		return false
	}

	return validHTTPSURL("https://"+rest) == nil
}

func validateXrayConfigs(cs []*hubv1.XrayConfig) error {
	const w = "node_config"
	if len(cs) > MaxXrayConfigs {
		return bad(reason.SizeCap, w, "%d xray configs", len(cs))
	}
	seen := map[string]bool{}
	total := 0
	for _, c := range cs {
		if c == nil {
			return bad(reason.BadSection, w, "empty xray config")
		}
		if err := lenIs(w, "xray config id", c.Id, 16); err != nil {
			return err
		}
		if seen[string(c.Id)] {
			return bad(reason.BadSection, w, "xray config listed twice")
		}
		seen[string(c.Id)] = true
		if c.Location > 0xFFFF {
			return bad(reason.BadEnum, w, "xray config location %d", c.Location)
		}
		if !validXrayTag(c.Tag) {
			return bad(reason.BadSection, w, "xray config tag is not [a-z0-9][a-z0-9-]{0,31}")
		}
		if c.Priority > MaxXrayPriority {
			return bad(reason.BadEnum, w, "xray config priority %d", c.Priority)
		}

		if !c.Enabled {
			return bad(reason.BadSection, w, "xray config is not enabled")
		}

		if len(c.FragmentJson) > MaxXrayFragment {
			return bad(reason.SizeCap, w, "xray fragment of %d bytes", len(c.FragmentJson))
		}
		if total += len(c.FragmentJson); total > MaxXrayFragments {
			return bad(reason.SizeCap, w, "xray fragments of %d bytes", total)
		}
		if len(c.AcceptedUnknown) > MaxAcceptedUnknown {
			return bad(reason.SizeCap, w, "%d accepted_unknown paths", len(c.AcceptedUnknown))
		}
		paths := map[string]bool{}
		for _, p := range c.AcceptedUnknown {
			if !xrayschema.ValidPath(p) || paths[p] {
				return bad(reason.BadSection, w, "accepted_unknown path is not a valid, distinct outbound path")
			}
			paths[p] = true
		}
	}
	return nil
}

func validateNodeConfigP4b(c *hubv1.NodeConfig) error {
	const w = "node_config"
	if c.GrantWidth < hubv1.GrantWidth_GRANT_WIDTH_UNSPECIFIED || c.GrantWidth > hubv1.GrantWidth_GRANT_WIDTH_CARRIER {
		return bad(reason.BadEnum, w, "grant_width %d", c.GrantWidth)
	}
	if len(c.ProbeUrls) > MaxProbeURLs {
		return bad(reason.SizeCap, w, "%d probe_urls", len(c.ProbeUrls))
	}
	for _, u := range c.ProbeUrls {
		if !validProbeURL(u) {
			return bad(reason.BadSection, w, "probe_url is not an http(s) URL with a plain host")
		}
	}
	if v := c.XraySchemaVersion; v != "" && !xrayschema.ValidReleaseTag(v) {
		return bad(reason.BadSection, w, "an xray release tag is not v<major>.<minor>.<patch>")
	}
	if len(c.BlockRootEpoch) != 0 {
		if err := lenIs(w, "block_root_epoch", c.BlockRootEpoch, 8); err != nil {
			return err
		}
	}
	return validateXrayConfigs(c.XrayConfigs)
}

const pngSignature = "\x89PNG\r\n\x1a\n"

func validPNGHeader(b []byte) bool {
	if len(b) < 33 || string(b[:8]) != pngSignature {
		return false
	}
	if binary.BigEndian.Uint32(b[8:12]) != 13 || string(b[12:16]) != "IHDR" {
		return false
	}
	w, h := binary.BigEndian.Uint32(b[16:20]), binary.BigEndian.Uint32(b[20:24])
	return w >= 1 && h >= 1 && w <= MaxBlockLogoSide && h <= MaxBlockLogoSide
}

func validateBlockLogo(logo, hash []byte) error {
	const w = "block_page"
	if len(logo) == 0 && len(hash) == 0 {
		return nil
	}
	if len(logo) == 0 || len(hash) == 0 {
		return bad(reason.BadSection, w, "logo and logo_hash are set together or not at all")
	}
	if len(logo) > MaxBlockLogo {
		return bad(reason.SizeCap, w, "logo of %d bytes", len(logo))
	}
	if sum := sha256.Sum256(logo); !bytes.Equal(sum[:], hash) {
		return bad(reason.HashMismatch, w, "logo_hash is not the SHA-256 of the logo")
	}
	if !validPNGHeader(logo) {
		return bad(reason.BadSection, w, "logo is not a PNG of at most %d by %d", MaxBlockLogoSide, MaxBlockLogoSide)
	}
	return nil
}

func ValidateCertBundle(b *hubv1.CertBundle) error {
	const w = "cert_bundle"
	if b == nil {
		return bad(reason.BadSection, w, "missing")
	}
	if len(b.WrappedKey) == 0 || len(b.WrappedKey) > MaxCertBundlePEM || len(b.ChainPem) == 0 || len(b.ChainPem) > MaxCertBundlePEM {
		return bad(reason.SizeCap, w, "wrapped_key of %d bytes or chain_pem of %d", len(b.WrappedKey), len(b.ChainPem))
	}
	if b.NotAfter <= 0 {
		return bad(reason.BadEnum, w, "not_after %d", b.NotAfter)
	}
	switch b.Use {
	case hubv1.CertUse_CERT_USE_UNSPECIFIED:
		if len(b.AccountHash) != 0 || len(b.BlockRootEpoch) != 0 {
			return bad(reason.BadSection, w, "account_hash or block_root_epoch on a zone bundle")
		}
	case hubv1.CertUse_CERT_USE_BLOCK_INTERMEDIATE:
		if err := lenIs(w, "account_hash", b.AccountHash, 16); err != nil {
			return err
		}
		if err := lenIs(w, "block_root_epoch", b.BlockRootEpoch, 8); err != nil {
			return err
		}
		if b.Kind != signv1.Kind_KIND_CERTS {
			return bad(reason.BadEnum, w, "kind %d on a block intermediate", b.Kind)
		}
	default:
		return bad(reason.BadEnum, w, "use %d", b.Use)
	}
	return nil
}

func KnownNodeFault(f hubv1.NodeFault) bool {
	_, defined := hubv1.NodeFault_name[int32(f)]
	return defined && f != hubv1.NodeFault_NODE_FAULT_UNSPECIFIED
}

func validateHeartbeatP4b(h *hubv1.Heartbeat) error {
	const w = "heartbeat"
	if len(h.XrayConfigs) > MaxXrayConfigs {
		return bad(reason.SizeCap, w, "%d xray_configs", len(h.XrayConfigs))
	}
	seen := map[string]bool{}
	for _, c := range h.XrayConfigs {
		if c == nil {
			return bad(reason.BadSection, w, "empty xray_configs item")
		}
		if err := lenIs(w, "xray config id", c.Id, 16); err != nil {
			return err
		}
		if seen[string(c.Id)] {
			return bad(reason.BadSection, w, "xray config reported twice")
		}
		seen[string(c.Id)] = true
		if len(c.FragmentSha256) != 0 {
			if err := lenIs(w, "fragment_sha256", c.FragmentSha256, 32); err != nil {
				return err
			}
		}
		if c.State < hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_PENDING || c.State > hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_LAST_GOOD {
			return bad(reason.BadEnum, w, "xray config state %d", c.State)
		}
		if !validText(c.Error, MaxXrayErrorChars, false) {
			return bad(reason.BadSection, w, "an xray config error is not valid text of at most %d characters", MaxXrayErrorChars)
		}
		if c.LatencyMs > MaxApplyMillis {
			return bad(reason.BadEnum, w, "xray config latency_ms %d", c.LatencyMs)
		}
	}
	if len(h.Faults) > MaxHeartbeatFaults {
		return bad(reason.SizeCap, w, "%d faults", len(h.Faults))
	}
	faults := map[hubv1.NodeFault]bool{}
	for _, f := range h.Faults {

		if f <= hubv1.NodeFault_NODE_FAULT_UNSPECIFIED {
			return bad(reason.BadEnum, w, "fault %d", f)
		}
		if faults[f] {
			return bad(reason.BadSection, w, "fault %d listed twice", f)
		}
		faults[f] = true
	}

	if h.SpoolBytes > MaxSpoolReport || h.SpoolDroppedRows > MaxSpoolReport {
		return bad(reason.BadEnum, w, "spool_bytes %d or spool_dropped_rows %d out of range", h.SpoolBytes, h.SpoolDroppedRows)
	}
	if h.BindError < hubv1.BindError_BIND_ERROR_UNSPECIFIED || h.BindError > hubv1.BindError_BIND_ERROR_PROXY_FAILED {
		return bad(reason.BadEnum, w, "bind_error %d", h.BindError)
	}

	if h.XrayVersion != "" && !xrayschema.ValidReleaseTag(h.XrayVersion) {
		return bad(reason.BadSection, w, "xray_version is not a release tag v<major>.<minor>.<patch>")
	}
	if u := h.XrayUpgrade; u != nil {
		if !validVersion(u.Fetched) || !validVersion(u.Version) {
			return bad(reason.BadSection, w, "an xray_upgrade version is not valid text")
		}
		for _, v := range []string{u.Fetched, u.Version} {
			if v != "" && !xrayschema.ValidReleaseTag(v) {
				return bad(reason.BadSection, w, "an xray_upgrade version is not a release tag v<major>.<minor>.<patch>")
			}
		}

		if u.Blocked && (u.Ok || u.Version == "") {
			return bad(reason.BadSection, w, "xray_upgrade blocked with ok set or with no version")
		}
		if len(u.FailedIds) > MaxXrayFailedIDs {
			return bad(reason.SizeCap, w, "%d failed_ids", len(u.FailedIds))
		}
		for _, id := range u.FailedIds {
			if err := lenIs(w, "failed_id", id, 16); err != nil {
				return err
			}
		}
	}
	return nil
}

func ValidateBlockKeyRequest(r *hubv1.BlockKeyRequest) error {
	if r == nil {
		return bad(reason.BadSection, "block_key_request", "missing")
	}
	return lenIs("block_key_request", "endpoint_id", r.EndpointId, 16)
}
