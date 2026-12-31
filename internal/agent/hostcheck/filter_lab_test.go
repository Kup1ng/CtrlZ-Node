//go:build linux && unboundlab

package hostcheck

// The host filter check against a real nft, in a network namespace of its own so that no rule
// of the runner is read or touched. Only nft says what `-j -t list ruleset` prints: that a set
// literal inside a rule survives the terse form, and how much a large ruleset comes to.
//
// scripts/unbound-lab.sh runs it, in the lab that already has root (hence the shared tag).

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx"
)

// netnsRunner runs a command inside the namespace through the agent's real runner, so the
// bound on the output is the real one.
type netnsRunner struct{ ns string }

func (r netnsRunner) Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	return r.RunLimit(ctx, sysx.MaxOutput, stdin, name, args...)
}

func (r netnsRunner) RunLimit(ctx context.Context, limit int, stdin []byte, name string, args ...string) ([]byte, error) {
	full := append([]string{"ip", "netns", "exec", r.ns, name}, args...)
	if os.Geteuid() != 0 {
		full = append([]string{"sudo", "-n"}, full...)
	}
	return sysx.ExecRunner{}.RunLimit(ctx, limit, stdin, full[0], full[1:]...)
}

func rootRun(t *testing.T, args ...string) {
	t.Helper()
	if os.Geteuid() != 0 {
		args = append([]string{"sudo", "-n"}, args...)
	}
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
}

// largeRuleset is a host with a block list in a set and thousands of rules, none of which
// stops what reaches the node: the one drop is of two TCP ports no listener uses.
func largeRuleset() []byte {
	var b strings.Builder
	b.WriteString("table ip filter {\n set blocked {\n  type ipv4_addr\n  elements = {")
	for i := range 60_000 {
		fmt.Fprintf(&b, "10.%d.%d.%d,", i>>16&255, i>>8&255, i&255)
	}
	b.WriteString("10.255.255.255 }\n }\n chain INPUT {\n  type filter hook input priority 0; policy accept;\n  tcp dport { 22, 2222 } drop\n")
	for i := range 9_000 {
		fmt.Fprintf(&b, "  ip saddr 172.%d.%d.1 counter accept\n", 16+i>>8&15, i&255)
	}
	b.WriteString(" }\n}\n")
	return []byte(b.String())
}

// Mutations caught: the call without its own bound (a real nft prints more than 1 MiB here), a
// flag nft does not take, and a form of the output in which the set literal of a rule is gone,
// which would turn the harmless drop into one that cannot be judged.
func TestHostFilterRealNftLab(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		if _, err := os.Stat("/usr/sbin/nft"); err != nil {
			t.Fatal("no nft binary: this lab cannot judge the host filter check")
		}
	}
	ns := "ctrlzhf" + strconv.Itoa(os.Getpid())
	rootRun(t, "ip", "netns", "add", ns)
	t.Cleanup(func() { rootRun(t, "ip", "netns", "del", ns) })
	run := netnsRunner{ns}
	ctx := context.Background()
	if _, err := run.Run(ctx, largeRuleset(), "nft", "-f", "-"); err != nil {
		t.Fatalf("the ruleset was not loaded: %v", err)
	}

	terse, err := run.RunLimit(ctx, maxRuleset, nil, "nft", "-j", "-t", "list", "ruleset")
	if err != nil {
		t.Fatal(err)
	}
	long, err := run.RunLimit(ctx, maxRuleset, nil, "nft", "-j", "list", "ruleset")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("nft -j: %d bytes, with -t: %d bytes", len(long), len(terse))
	if _, err := run.Run(ctx, nil, "nft", "-j", "-t", "list", "ruleset"); !errors.Is(err, sysx.ErrOutputTooLong) {
		t.Fatalf("the ruleset of the test is not over the command cap (%d bytes, %v)", len(terse), err)
	}

	if bad, known := HostFilter(ctx, run, "inet", "ctrlz_agent"); bad || !known {
		t.Errorf("a large ruleset that stops nothing: bad=%v known=%v", bad, known)
	}
	if _, err := run.Run(ctx, []byte("add rule ip filter INPUT tcp dport { 22, 853 } drop\n"), "nft", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	if bad, known := HostFilter(ctx, run, "inet", "ctrlz_agent"); !bad || !known {
		t.Errorf("a drop of TCP 853 in a large ruleset: bad=%v known=%v", bad, known)
	}
}
