package agent

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/bundles"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/nodeupgrade"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/rootzone"
)

// The P6 parts that live in the agent's own package because they need its transfer connection, its
// clock, the supervisor and the socket to dns: the fetch of the signed bundles the hub wants
// (package bundles) and the local root zone (package rootzone). Both are Parts, so the agent runs
// them, hands them each applied NodeConfig and asks them to fill the Heartbeat like any other.

// rebootRequiredPath is the file Ubuntu's packages leave when a restart is owed (update-notifier).
const rebootRequiredPath = "/var/run/reboot-required"

func orDefault(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

// startBundleParts builds the two parts and adds them to the agent's parts. The root zone loads
// first and tells the supervisor which shape the units start with, so a restart of the agent does
// not flap the resolvers between shapes.
func (a *Agent) startBundleParts() {
	cfg := a.cfg
	hubTime := func() int64 { return a.hubNow() }
	a.rz = rootzone.New(rootzone.Config{
		Dir:     orDefault(cfg.RootZoneDir, UnboundConfDir),
		Anchors: cfg.RootAnchors, Hints: cfg.RootHints,
		Apply: a.unb, Faults: cfg.Faults, Alert: a.al,
		Now: func() time.Time { return time.Unix(hubTime(), 0) },
	})
	a.unb.SetRoot(a.rz.Load())
	a.bundles = bundles.New(bundles.Config{
		Hub:      func() bundles.Hub { return a.xferPool.Client() },
		Root:     cfg.TrustRoot,
		Dir:      orDefault(cfg.BundlesDir, filepath.Join(cfg.Root, "bundles")),
		Versions: orDefault(cfg.VersionsDir, path.Dir(installedVersionPath)),
		Now:      hubTime,
		Ready:    a.bundleReady,
		Alert:    a.al,
	})
	// The upgrade part decides from the same version files as the bundles part and writes its request
	// under the same root, so a harness that moves them moves both; empty values keep the production paths.
	nup := nodeupgrade.Config{Versions: cfg.VersionsDir, Ready: a.bundles.NodeReady}
	if cfg.Root != "" {
		nup.RequestDir = filepath.Join(cfg.Root, "upgrade")
	}
	a.nup = nodeupgrade.New(nup)
	a.cfg.Parts = append(slices.Clone(cfg.Parts), a.rz, a.bundles, a.nup)
}

// bundleReady is the step after the rename of a data bundle (p6-ops 7.2): the geoip pair goes to
// dns through CAT N1's sender, the root zone to the root zone part. The code is what the bundle's
// report says when it fails.
func (a *Agent) bundleReady(ctx context.Context, k signv1.Kind, _ uint64, dir string, m *signv1.Manifest) (string, error) {
	switch k {
	case signv1.Kind_KIND_GEOIP:
		var country, asn string
		for _, f := range m.GetFiles() {
			switch f.Path {
			case "country.mmdb":
				country = filepath.Join(dir, f.Path)
			case "asn.mmdb":
				asn = filepath.Join(dir, f.Path)
			}
		}
		if err := a.cfg.DNS.PublishGeoIP(country, asn); err != nil {
			return bundles.CodeImport, err
		}
	case signv1.Kind_KIND_DNSROOT:
		if err := a.rz.Offer(ctx, filepath.Join(dir, "root.zone")); err != nil {
			return bundles.CodeZone, err
		}
	}
	return "", nil
}

// heartbeatHost fills the Heartbeat fields that are the host's and not a part's (p6-ops 7.4).
func (a *Agent) heartbeatHost(hb *hubv1.Heartbeat) {
	hb.RootVersion = a.rootVersion()
	reboot := a.cfg.RebootRequired
	if reboot == nil {
		reboot = func() bool { _, err := os.Stat(rebootRequiredPath); return err == nil }
	}
	hb.RebootRequired = reboot()
	osv := a.cfg.OSVersion
	if osv == nil {
		osv = readOSVersion
	}
	hb.OsVersion = printableASCII(osv(), 64)
}

// readOSVersion is PRETTY_NAME of os-release ("Ubuntu 24.04.3 LTS"), or "" when it does not read.
func readOSVersion() string {
	b, err := os.ReadFile(osReleasePath)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

// printableASCII keeps the printable ASCII of s up to max bytes: the validator of the field takes
// nothing else, and a Heartbeat that fails it is refused whole.
func printableASCII(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r < 0x7f && b.Len() < max {
			b.WriteRune(r)
		}
	}
	return b.String()
}
