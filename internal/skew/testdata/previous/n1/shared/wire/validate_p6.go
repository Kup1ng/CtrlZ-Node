package wire

import (
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

const (
	MaxRootChain    = 16
	MaxRootEnvelope = 16 << 10

	MaxBundleItems = 8

	MaxBundleCode = 32
	MaxOSVersion  = 64

	MaxBundleVersion = 1 << 53
)

func fetchableKind(k signv1.Kind) bool {
	switch k {
	case signv1.Kind_KIND_GEOIP, signv1.Kind_KIND_DNSROOT, signv1.Kind_KIND_NODE,
		signv1.Kind_KIND_XRAY, signv1.Kind_KIND_UNBOUND, signv1.Kind_KIND_OS_DEBS:
		return true
	}
	return false
}

func KnownBundleKind(k signv1.Kind) bool { return fetchableKind(k) }

func KnownBundleState(s hubv1.BundleReportState) bool {
	return s >= hubv1.BundleReportState_BUNDLE_REPORT_STATE_FETCHING && s <= hubv1.BundleReportState_BUNDLE_REPORT_STATE_FAILED
}

func KnownRootZoneState(s hubv1.RootZoneState) bool {
	return s >= hubv1.RootZoneState_ROOT_ZONE_STATE_NONE && s <= hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ISOLATED
}

func kindFromAhead(k signv1.Kind) bool {
	_, defined := signv1.Kind_name[int32(k)]
	return k > 0 && !defined
}

func validateNodeConfigP6(c *hubv1.NodeConfig) error {
	const w = "node_config"
	if len(c.RootChain) > MaxRootChain {
		return bad(reason.SizeCap, w, "%d root_chain items", len(c.RootChain))
	}
	for _, e := range c.RootChain {
		if len(e) == 0 || len(e) > MaxRootEnvelope {
			return bad(reason.SizeCap, w, "a root_chain item of %d bytes, want 1 to %d", len(e), MaxRootEnvelope)
		}
	}
	if len(c.WantedBundles) > MaxBundleItems {
		return bad(reason.SizeCap, w, "%d wanted_bundles", len(c.WantedBundles))
	}
	seen := map[signv1.Kind]bool{}
	for _, b := range c.WantedBundles {
		if b == nil {
			return bad(reason.BadSection, w, "empty wanted_bundles item")
		}

		if !fetchableKind(b.Kind) && !kindFromAhead(b.Kind) {
			return bad(reason.BadEnum, w, "wanted bundle kind %d", b.Kind)
		}
		if fetchableKind(b.Kind) {
			if seen[b.Kind] {
				return bad(reason.BadSection, w, "wanted bundle kind %d listed twice", b.Kind)
			}
			seen[b.Kind] = true
		}
		if b.Version == 0 || b.Version > MaxBundleVersion {
			return bad(reason.BadEnum, w, "wanted bundle version %d", b.Version)
		}
	}
	return nil
}

func validateHeartbeatP6(h *hubv1.Heartbeat) error {
	const w = "heartbeat"
	if len(h.Bundles) > MaxBundleItems {
		return bad(reason.SizeCap, w, "%d bundles", len(h.Bundles))
	}
	seen := map[signv1.Kind]bool{}
	for _, b := range h.Bundles {
		if b == nil {
			return bad(reason.BadSection, w, "empty bundles item")
		}

		if !fetchableKind(b.Kind) && !kindFromAhead(b.Kind) {
			return bad(reason.BadEnum, w, "bundle report kind %d", b.Kind)
		}
		if fetchableKind(b.Kind) {
			if seen[b.Kind] {
				return bad(reason.BadSection, w, "bundle report kind %d listed twice", b.Kind)
			}
			seen[b.Kind] = true
		}
		if b.State < hubv1.BundleReportState_BUNDLE_REPORT_STATE_FETCHING {
			return bad(reason.BadEnum, w, "bundle report state %d", b.State)
		}
		if b.Version > MaxBundleVersion || b.InstalledVersion > MaxBundleVersion {
			return bad(reason.BadEnum, w, "bundle report version out of range")
		}
		if !printableASCII(b.Code, MaxBundleCode) {
			return bad(reason.BadSection, w, "a bundle report code is not printable ASCII of at most %d bytes", MaxBundleCode)
		}
	}
	if h.RootVersion > MaxBundleVersion {
		return bad(reason.BadEnum, w, "root_version %d out of range", h.RootVersion)
	}
	if z := h.RootZone; z != nil {

		if z.State < hubv1.RootZoneState_ROOT_ZONE_STATE_NONE {
			return bad(reason.BadEnum, w, "root_zone state %d", z.State)
		}
		if z.ExpiresAt < 0 || z.ExpiresAt > MaxSpoolReport {
			return bad(reason.BadEnum, w, "root_zone expires_at %d out of range", z.ExpiresAt)
		}
	}
	if !printableASCII(h.OsVersion, MaxOSVersion) {
		return bad(reason.BadSection, w, "os_version is not printable ASCII of at most %d bytes", MaxOSVersion)
	}
	return nil
}
