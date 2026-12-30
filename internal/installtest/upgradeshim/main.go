// Command upgradeshim runs the node's upgrade code as a program, for the container install test: the real
// ctrlz-node binary is built into the bundles by the release, and the test must exercise the same code
// path (the staging copy, the root-owned ctrlz-verify, apply.sh) with the container's own host.
//
//	upgradeshim N          the operator's `ctrlz-node upgrade N`
//	upgradeshim unit       the root one-shot behind ctrlz-upgrade.path (`ctrlz-node upgrade-unit`)
//	upgradeshim rollback   the operator's `ctrlz-node rollback`
//	upgradeshim sign-os DIR VERSION SEED...   signs the packages a scenario built (signos.go)
//
// The container has no systemd and no network. In unit mode the three things that would ask them are
// answered from files the scenario puts in /stubcfg, so that every verdict of the judgement can be made
// to happen: unit-fail.UNIT (the unit failed by itself), unit-down.UNIT (it stopped cleanly), old.PID (the
// process runs the old binary) and soa-fail (the zone does not answer). Nothing else differs from the
// production setup; the paths, the lock, the verifier and apply.sh are the real ones.
package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/upgrade"
)

const stub = "/stubcfg/"

func exists(name string) bool {
	_, err := os.Lstat(stub + name)
	return err == nil
}

// pids are the main PIDs the fake systemd reports, one for each unit the judgement looks at.
var pids = map[string]int{"ctrlz-dns.service": 100, "ctrlz-agent.service": 200, "ctrlz-unbound.service": 300, "ctrlz-unbound-free.service": 301}

func unitEnv() upgrade.UnitEnv {
	u := upgrade.DefaultUnit()
	u.Watch, u.ServedWithin = 5, 3
	u.Sleep = func(time.Duration) {}
	u.Serving = func() (upgrade.Serving, error) {
		return upgrade.Serving{Zones: []string{"ctrlz.test"}, DNS: netip.MustParseAddr("10.0.0.5"), Free: exists("free")}, nil
	}
	u.Units = func(_ context.Context, unit string) (upgrade.UnitState, error) {
		pid, ok := pids[unit]
		if !ok {
			return upgrade.UnitState{}, errors.New("unknown unit")
		}
		switch {
		case exists("unit-fail." + unit):
			return upgrade.UnitState{Active: "failed", Sub: "failed", Result: "exit-code", MainPID: 0}, nil
		case exists("unit-down." + unit):
			return upgrade.UnitState{Active: "inactive", Sub: "dead", Result: "success"}, nil
		}
		return upgrade.UnitState{Active: "active", Sub: "running", Result: "success", MainPID: pid}, nil
	}
	u.RunsNew = func(pid int) bool { return !exists("old." + strconv.Itoa(pid)) }
	u.SOA = func(context.Context, string, string, string) error {
		if exists("soa-fail") {
			return errors.New("no answer")
		}
		return nil
	}
	return u
}

func main() {
	args := os.Args[1:]
	if len(args) > 2 && args[0] == "sign-os" {
		if err := signOS(args[1], args[2], args[3:]); err != nil {
			os.Stderr.WriteString("upgradeshim sign-os: " + err.Error() + "\n")
			os.Exit(1)
		}
		return
	}
	if len(args) == 1 {
		switch args[0] {
		case "unit":
			os.Exit(unitEnv().Run(context.Background()))
		case "rollback":
			u := unitEnv()
			if err := u.Rollback(context.Background()); err != nil {
				os.Stderr.WriteString("ctrlz-node rollback: " + err.Error() + "\n")
				os.Exit(1)
			}
			return
		}
	}
	os.Exit(upgrade.Run(args))
}
