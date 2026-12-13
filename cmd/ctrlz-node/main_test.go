package main

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

func TestRunRolesThatNeedNoSystem(t *testing.T) {
	if got := run(nil); got != 2 {
		t.Errorf("no role: exit %d", got)
	}
	if got := run([]string{"nope"}); got != 2 {
		t.Errorf("unknown role: exit %d", got)
	}
	if got := run([]string{"version"}); got != 0 {
		t.Errorf("version: exit %d", got)
	}
}

func TestTheQueryPathIsJoined(t *testing.T) {
	// A nil factory would run the refusing handler: the node would serve nothing.
	if queryPath() == nil {
		t.Fatal("the dns role has no query path")
	}
}

// The upgrade subcommand reaches internal/upgrade (it is not an unknown role, which
// exits 2 with "unknown role"): a bad version is its own usage error, and a good one
// is refused on a host that was not installed by node.sh (or, off root, as not root).
func TestUpgradeSubcommandIsWired(t *testing.T) {
	if got := run([]string{"upgrade"}); got != 2 {
		t.Errorf("upgrade with no version: exit %d", got)
	}
	if got := run([]string{"upgrade", "one"}); got != 2 {
		t.Errorf("upgrade with a bad version: exit %d", got)
	}
	if got := run([]string{"upgrade", "4000000000"}); got != 1 {
		t.Errorf("upgrade on a host with no install: exit %d, want a refusal (1)", got)
	}
}

// S-r1-2, S-r2-3: a build that nobody stamped reports the contract version it was built with only once the tree has the
// free listener, and that passes the gate of the free-DNS switch; before that it says "dev", which fails the gate closed,
// so a tree that merely synced shared 1.11.0 cannot let free DNS be switched on. A stamped build reports its own.
func TestReportedVersionPassesTheFreeDNSGate(t *testing.T) {
	old := version
	t.Cleanup(func() { version = old })

	version = "dev"
	got := reportedVersion()
	meets := wire.NodeVersionAtLeast(got, wire.MinFreeIPNodeVersion)
	if freeListenerBuilt && (got == "dev" || !meets) {
		t.Errorf("an unstamped build with the free listener reports %q, which does not meet %q", got, wire.MinFreeIPNodeVersion)
	}
	if !freeListenerBuilt && (got != "dev" || meets) {
		t.Errorf("an unstamped build without the free listener reports %q and meets the gate %v; it must fail the gate closed", got, meets)
	}
	version = "2.0.1"
	if got := reportedVersion(); got != "2.0.1" {
		t.Errorf("a stamped build reports %q, want its own", got)
	}
}
