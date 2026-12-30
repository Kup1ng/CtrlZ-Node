// Command ctrlz-node is the one node binary. systemd starts it as separate
// services (dns, proxy, agent), so a crash in the proxy cannot take DNS down and
// each service gets only the privileges and sockets it needs. One binary keeps
// the roles in lockstep: they cannot be upgraded out of sync.
//
// Roles: dns serves queries, agent holds the panel link and the host side, proxy
// is idle in P4 and binds nothing, block serves the branded block page (internal/blockpage), upgrade is the root one-shot that installs a
// downloaded node bundle (internal/upgrade), upgrade-unit and rollback are its two other roots (the unit the agent's
// request starts, and the way back), check-policy is what an upgrade asks a staged build, version prints the version.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	shared "github.com/Kup1ng/CtrlZ-Shared"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent"
	"github.com/Kup1ng/CtrlZ-Node/internal/blockpage"
	"github.com/Kup1ng/CtrlZ-Node/internal/config"
	"github.com/Kup1ng/CtrlZ-Node/internal/dnsrole"
	"github.com/Kup1ng/CtrlZ-Node/internal/policycheck"
	"github.com/Kup1ng/CtrlZ-Node/internal/proxy"
	"github.com/Kup1ng/CtrlZ-Node/internal/querypath"
	"github.com/Kup1ng/CtrlZ-Node/internal/upgrade"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayctl"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
)

// version is stamped at release time with -ldflags "-X main.version=...". An unstamped build reports the version of the
// shared contract it was built with once this tree holds the free listener (reportedVersion), so a plain go build of a
// tree that has the feature can still let free DNS be switched on (S-r1-2). A release stamps its own semantic version,
// which must not be below the contract version of its shared module.
var version = "dev"

// freeListenerBuilt says whether this tree serves the third address (the free listener, RoleHold handling) and not only
// parses it. The hub refuses to switch free DNS on while a node reports less than wire.MinFreeIPNodeVersion, and the
// contract version of the shared module says only what the node was built against: a tree that merely synced shared
// 1.11.0 would otherwise report 1.11.0 and pass a gate that exists to keep free users off DNS_IP, where a claim can
// identify them (S-r2-3, S-r2-4). Lane N of D82 sets this to true in the commit that lands the listener, and
// not before. A stamped release says what it contains by its own number and is not read through this.
const freeListenerBuilt = true

// reportedVersion is what the node tells the hub in Heartbeat and EnrollRequest and prints for "version". An unstamped
// build says "dev", which fails the gate closed, until the tree has the feature the gate stands for.
func reportedVersion() string {
	if version != "dev" {
		return version
	}
	if freeListenerBuilt {
		return shared.ContractVersion()
	}
	return version
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ctrlz-node dns|proxy|agent|block|xrayctl|xray-run <slot>|upgrade <version>|upgrade-unit|rollback|upgrade xray <version>|upgrade unbound <version> [--serving]|upgrade os <version> [--serving] [--repair]|grants-stats|check-policy|version")
		return 2
	}
	if args[0] == "version" {
		fmt.Println(reportedVersion())
		return 0
	}
	// check-policy says whether this build can read the policy the node serves (p7-admin-ops 10.3). The upgrade
	// runs it on a staged build; it needs no signal context, so that the upgrade's TERM simply ends it.
	if args[0] == "check-policy" {
		return policycheck.Run(policycheck.DefaultImageDir, os.Stdout, os.Stderr)
	}
	// upgrade is the root one-shot of 7.1. It handles HUP, INT and TERM itself, so that
	// apply.sh's exit trap runs and the staging directory is removed; it must not sit
	// under the signal context below, which would turn the first signal into a plain
	// cancel that nothing here waits for.
	// xray-run replaces itself with Xray (7.6), so it too needs no signal context.
	if args[0] == "xray-run" {
		return xrayrun.Run(args[1:], xrayrun.OSEnv())
	}
	if args[0] == "upgrade" && len(args) > 1 && args[1] == "xray" {
		return upgrade.RunXray(args[2:])
	}
	if args[0] == "upgrade" && len(args) > 1 && args[1] == "unbound" {
		return upgrade.RunDebs(upgrade.KindUnbound, args[2:])
	}
	if args[0] == "upgrade" && len(args) > 1 && args[1] == "os" {
		return upgrade.RunDebs(upgrade.KindOS, args[2:])
	}
	if args[0] == "upgrade" {
		return upgrade.Run(args[1:])
	}
	// upgrade-unit is what ctrlz-upgrade.service runs when the agent asked for a version (p7-admin-ops 10.3),
	// and rollback is the same step 4 by hand. Both are root, and both handle the signals themselves.
	if args[0] == "upgrade-unit" {
		return upgrade.RunUnit()
	}
	if args[0] == "rollback" {
		return upgrade.RunRollback(args[1:])
	}
	// grants-stats is a one-shot for root (p4b 4.3): it reads the counters from dns.
	if args[0] == "grants-stats" {
		return grantsStats(os.Stdout, os.Stderr, querypath.ProxyPath)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errOut := serviceOutput(args[0])
	var err error
	switch args[0] {
	case "dns":
		clearRunDir(filepath.Dir(querypath.ProxyPath))
		err = runDNS(ctx)
	case "proxy":
		// Binds nothing until dns has sent its config over proxy.sock (p4b 5.1).
		err = proxy.Run(ctx, config.Load())
	case "agent":
		// The parts that live in packages importing agent (the Xray manager) are built
		// by the tune hook, because boot cannot import them without a cycle.
		err = runAgent(ctx, reportedVersion(), agent.MainWith)
	case "block":
		// The branded block page process (p4b-proxy 10): unit ctrlz-block, no capability.
		clearRunDir(filepath.Dir(blockpage.DefaultServeSock))
		err = blockpage.Run(ctx, blockpage.Config{})
	case "xrayctl":
		// The privileged Xray helper (p4b-proxy 3.2): starts and stops Xray for the manager.
		err = xrayctl.Main(ctx, "")
	default:
		fmt.Fprintf(os.Stderr, "unknown role %q\n", args[0])
		return 2
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(errOut, "ctrlz-node %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

// runAgent starts the agent with the parts that live outside package agent. mainWith is
// agent.MainWith in production; a test hands its own to see what this passes as the
// tune, because a merge that drops the line leaves the agent without the Xray manager
// and builds and passes every test of the manager alone.
func runAgent(ctx context.Context, version string, mainWith func(context.Context, string, func(*agent.Config)) error) error {
	return mainWith(ctx, version, wireXray)
}

func runDNS(ctx context.Context) error {
	return dnsrole.Run(ctx, dnsrole.Config{
		Root:      envOr("CTRLZ_ROOT", agent.DefaultRoot),
		AgentConf: envOr("CTRLZ_AGENT_CONF", agent.DefaultConf),
		SockPath:  envOr("CTRLZ_AGENT_SOCK", agent.DefaultSock),
		Build:     queryPath(),
	})
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
