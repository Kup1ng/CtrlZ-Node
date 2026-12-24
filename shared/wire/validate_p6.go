package wire

import (
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

// Limits of P6 operations (p6-ops 7.4, 12). All D31 numbers.
const (
	// MaxRootChain and MaxRootEnvelope bound NodeConfig.root_chain: the newest 16 root versions,
	// each a marshalled Envelope that holds a Root of at most a few keys and their signatures.
	MaxRootChain    = 16
	MaxRootEnvelope = 16 << 10
	// MaxBundleItems bounds wanted_bundles and Heartbeat.bundles: six kinds can be fetched, and 8
	// leaves room for a kind the next phase adds without a second contract change.
	MaxBundleItems = 8
	// MaxBundleCode and MaxOSVersion are in bytes of printable ASCII.
	MaxBundleCode = 32
	MaxOSVersion  = 64
	// MaxBundleVersion bounds every bundle and root version on the wire. The hub keeps them in
	// bigint and JSON columns, which hold the integers up to 2^53 exactly; a version is a number
	// of the form YYYYMMDDHHMM, about 2e11, so no real value is near it.
	MaxBundleVersion = 1 << 53
)

// fetchableKind reports the kinds the kinds a node may be told to fetch (p6-ops 7.1). services and filters
// are never among them: a services bundle holds the never-proxied list in plain text (D42).
func fetchableKind(k signv1.Kind) bool {
	switch k {
	case signv1.Kind_KIND_GEOIP, signv1.Kind_KIND_DNSROOT, signv1.Kind_KIND_NODE,
		signv1.Kind_KIND_XRAY, signv1.Kind_KIND_UNBOUND, signv1.Kind_KIND_OS_DEBS:
		return true
	}
	return false
}

// KnownBundleKind says whether this shared lets a node fetch kind k. ValidateNodeConfig and ValidateHeartbeat let a
// kind number that no shared of this version defines pass (a peer on a later shared that added a seventh kind), and
// the consumer skips it with this test, the way the hub skips a fault KnownNodeFault does not know (G-XG-32): a
// peer ahead of us must not cost the other side its whole message (SH14-r1-3, r1-4). A kind this shared defines but
// does not allow (services, filters, certs, images, panel, unspecified) is still refused: that peer is broken, not new.
func KnownBundleKind(k signv1.Kind) bool { return fetchableKind(k) }

// KnownBundleState says whether this shared defines s for a BundleReport. A state above FAILED passes the validator
// and the hub counts and skips that report.
func KnownBundleState(s hubv1.BundleReportState) bool {
	return s >= hubv1.BundleReportState_BUNDLE_REPORT_STATE_FETCHING && s <= hubv1.BundleReportState_BUNDLE_REPORT_STATE_FAILED
}

// KnownRootZoneState says whether this shared defines s for a RootZoneReport.
func KnownRootZoneState(s hubv1.RootZoneState) bool {
	return s >= hubv1.RootZoneState_ROOT_ZONE_STATE_NONE && s <= hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ISOLATED
}

// kindFromAhead is true for a kind number this shared does not define at all and that is positive: a kind a later
// shared added. Zero, negative numbers and every defined kind are not "ahead", so they keep their refusal.
func kindFromAhead(k signv1.Kind) bool {
	_, defined := signv1.Kind_name[int32(k)]
	return k > 0 && !defined
}

// validateNodeConfigP6 checks root_chain and wanted_bundles. What a chain proves is the
// agent's to verify; here it is only bounded, so a hostile or broken hub cannot hand a node an
// unbounded list to parse.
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
		// A kind from a later shared is not fetched here, and the rest of the config is applied as before. The version rule
		// still holds for it, and it counts for MaxBundleItems above, so a hub cannot make the list unbounded.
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

// validateHeartbeatP6 checks the Heartbeat fields P6 added. A node of an earlier build sends
// none of them, and every zero reads as "not reported".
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
		// A kind or a state a later shared added passes, and the hub skips and counts it (KnownBundleKind, KnownBundleState),
		// so a node ahead of the hub keeps its applied_seq, health and role-hold state. Zero, a negative number and a kind this
		// shared defines but does not allow stay refused.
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
		// A state above STALE_ISOLATED is a later shared's: it passes and the hub treats the report as unknown (KnownRootZoneState).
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
