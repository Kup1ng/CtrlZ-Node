package agent

import (
	"context"
	"errors"
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/hostcheck"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx/fake"
)

// The rounds of the host filter check are counted here without a clock: one call is one round.
// Mutations caught: the fault raised at the first failed read (a busy nft), never raised (the
// check silently not running), a count that a good read does not reset, a fault that a good read
// does not lift, and a stopping agent counting its cut read.
func TestHostFilterUnreadForSeveralRoundsIsAFault(t *testing.T) {
	clean := []byte(`{"nftables":[{"metainfo":{"json_schema_version":1}}]}`)
	busy := true
	al := &alert.Memory{}
	a := &Agent{al: al, cfg: Config{Faults: NewFaults(), Runner: &fake.Runner{Reply: func(fake.Call) ([]byte, error) {
		if busy {
			return nil, errors.New("exit status 1")
		}
		return clean, nil
	}}}}
	ctx := context.Background()
	fault := func() bool { return a.cfg.Faults.Has(hubv1.NodeFault_NODE_FAULT_HOST_FILTER) }
	rounds := func(n int) {
		for range n {
			a.hostFilter(ctx)
		}
	}

	rounds(hostcheck.UnknownRounds - 1)
	if fault() || al.Count(alert.HostFilterUnread) != 0 {
		t.Fatal("a fault before the last round")
	}
	rounds(1)
	if !fault() || al.Count(alert.HostFilterUnread) != 1 {
		t.Fatalf("no fault after %d failed reads", hostcheck.UnknownRounds)
	}

	busy = false
	rounds(1)
	if fault() || al.Cleared(alert.HostFilterUnread) != 1 {
		t.Fatal("a good read did not lift the fault")
	}
	// The count starts over: the earlier failures do not add to later ones.
	busy = true
	rounds(hostcheck.UnknownRounds - 1)
	if fault() {
		t.Fatal("the count was not reset by the good read")
	}

	stopped, cancel := context.WithCancel(ctx)
	cancel()
	for range hostcheck.UnknownRounds {
		a.hostFilter(stopped)
	}
	if fault() {
		t.Fatal("reads cut by the agent's own stop were counted")
	}
}

// A fault that a good read raised stands while nft cannot be asked for a moment (7.5).
// Mutation caught: one failed read, or any number below UnknownRounds, lifting it.
func TestAFailedReadDoesNotLiftAStandingHostFilterFault(t *testing.T) {
	filtering := []byte(`{"nftables":[{"chain":{"family":"ip","table":"filter","name":"INPUT","type":"filter","hook":"input","prio":0,"policy":"drop"}}]}`)
	busy := false
	a := &Agent{al: &alert.Memory{}, cfg: Config{Faults: NewFaults(), Runner: &fake.Runner{Reply: func(fake.Call) ([]byte, error) {
		if busy {
			return nil, errors.New("exit status 1")
		}
		return filtering, nil
	}}}}
	fault := func() bool { return a.cfg.Faults.Has(hubv1.NodeFault_NODE_FAULT_HOST_FILTER) }
	a.hostFilter(context.Background())
	if !fault() {
		t.Fatal("a filtering ruleset raised no fault")
	}
	busy = true
	for i := 1; i < hostcheck.UnknownRounds; i++ {
		a.hostFilter(context.Background())
		if !fault() {
			t.Fatalf("failed read %d lifted the fault", i)
		}
	}
}
