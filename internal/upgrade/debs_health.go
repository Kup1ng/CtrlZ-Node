package upgrade

// What a new Unbound is held to after `upgrade unbound` (p6-ops 7.3, 11.4). It must answer
// `localhost.`, always. It must also resolve whatever the set that ran before it resolved, which is
// looked at before the install: a process that still runs the old files is not a control that
// lasts, because the agent restarts both onto the new ones within seconds of dpkg's status file
// changing (unbound.Supervisor, restartIfStale). A failure that the line out of the country
// explains never takes a package back.
//
// "Before the install" is only true of the first run. One that was killed, or whose rollback
// failed, leaves the new files in place and the number where it was, so the operator can run it
// again, and that second look would see the broken set and ask nothing of it. The first look is
// therefore kept on disk until a set is known to meet it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
)

// A question is asked until it is answered once, lookTries times or for lookBudget, with a pause
// between. A refusal comes back in milliseconds, so tries without a pause would all fall into one
// bad instant: the free process's limit per zone is one an anonymous client can fill on purpose.
const (
	lookTries  = 10
	lookBudget = 15 * time.Second
)

// recheckHealth is how long a resolver has, after one more restart, when the outside answers and
// it did not (see waitHealthy).
const recheckHealth = 30 * time.Second

// baselineName is the file under KeepDir that holds `before` while an upgrade is unfinished.
const baselineName = "unbound-could"

// ability is which of the two questions that go through the validator and the iterator one
// resolver answered.
type ability struct{ Root, Name bool }

// before is what the two resolvers did while the set that ran was still the running one.
type before struct {
	Could [len(resolvers)]ability
	// Roots are the root servers of the hints installed then: the new package replaces the file.
	Roots []netip.AddrPort
	// Handed is what the runs of this unfinished upgrade handed to apt (see debs_handed.go).
	Handed handed `json:",omitempty"`
}

// heldTo is what the new set will be held to: what the resolvers do now, and also what they did
// before an earlier run that did not finish. It is on disk when heldTo returns. first says that no
// earlier record stood.
func (e DebsEnv) heldTo(ctx context.Context) (was before, first bool, err error) {
	path := filepath.Join(e.KeepDir, baselineName)
	raw, err := readNoLink(path, maxBaseline)
	var old before
	if err == nil && raw != nil {
		err = json.Unmarshal(raw, &old)
	}
	if err != nil {
		// Going on without it would judge the set by what is running, which may be the broken one.
		return before{}, false, fmt.Errorf("%s, the record of an unfinished upgrade, does not read; nothing was changed (remove it when the resolvers are known to be well)", path)
	}
	was = e.lookBefore(ctx)
	if err := ctx.Err(); err != nil {
		return before{}, false, err
	}
	if raw != nil {
		fmt.Fprintf(e.Stderr, "note: an earlier upgrade did not finish; what the resolvers answered before it is asked of this one too (%s)\n", path)
		fmt.Fprintf(e.Stderr, "note: %s\n", e.recordHint())
		// A record of the script still here is from a run that was killed before it could fold it in.
		left, _ := readHanded(filepath.Join(e.KeepDir, handedName))
		was.Handed = left.then(old.Handed)
		for i := range was.Could {
			was.Could[i].Root = was.Could[i].Root || old.Could[i].Root
			was.Could[i].Name = was.Could[i].Name || old.Could[i].Name
		}
		if len(old.Roots) > 0 {
			was.Roots = old.Roots
		}
	}
	for i, r := range resolvers {
		if c := was.Could[i]; !c.Root || !c.Name {
			fmt.Fprintf(e.Stderr, "note: %s does not resolve everything now (`. SOA` %t, a new name %t); what fails now is not judged after the upgrade\n",
				r.unit, c.Root, c.Name)
		}
	}
	if err := e.writeBaseline(was); err != nil {
		return before{}, false, fmt.Errorf("writing down what the resolvers answer now; nothing was changed: %w", err)
	}
	return was, raw == nil, nil
}

// writeBaseline puts the record on disk, synced before it is renamed into place: a power cut during
// the install is one of the cases.
func (e DebsEnv) writeBaseline(was before) error {
	out, err := json.Marshal(was)
	if err != nil {
		return err
	}
	return (XrayEnv{}).writeAtomic(filepath.Join(e.KeepDir, baselineName), out, 0o600)
}

// recordHint is the way out when the record itself is what fails every run: it holds a later run to
// what the resolvers could do before, also when what took that away is not the package.
func (e DebsEnv) recordHint() string {
	return fmt.Sprintf("if the cause is not the package (check the unit that fails and its outgoing address), remove %s to judge the next run by what runs then",
		filepath.Join(e.KeepDir, baselineName))
}

// forgetBaseline drops the record. One that cannot be removed only asks more of a later run.
func (e DebsEnv) forgetBaseline() {
	path := filepath.Join(e.KeepDir, baselineName)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(e.Stderr, "note: %s could not be removed; remove it by hand\n", path)
	}
}

// lookBefore asks both resolvers what they do now.
func (e DebsEnv) lookBefore(ctx context.Context) before {
	var b before
	// Hints that do not read leave no way to tell a cut line from a broken resolver, and then
	// nothing that needs the network is held against the new package.
	b.Roots, _ = unbound.RootServers(e.RootHints)
	for i, r := range resolvers {
		b.Could[i] = ability{Root: e.answers(ctx, e.Root, r.addr), Name: e.answers(ctx, e.Name, r.addr)}
	}
	return b
}

func (e DebsEnv) answers(ctx context.Context, ask func(context.Context, string) error, addr string) bool {
	if ask == nil {
		return false
	}
	start := e.now()
	for try := 1; ; try++ {
		if ask(ctx, addr) == nil {
			return true
		}
		if try >= lookTries || ctx.Err() != nil || e.now().Sub(start) >= lookBudget {
			return false
		}
		e.sleep(e.poll())
	}
}

// unresolved is a resolver that answers `localhost.` and no longer answers what it answered before.
type unresolved struct {
	what string
	err  error
	// needsLine says the question needs the network, so the failure is the package's only if the
	// outside answers.
	needsLine bool
}

func (u *unresolved) Error() string {
	return fmt.Sprintf("no longer resolves %s as before the upgrade: %v", u.what, u.err)
}

func (u *unresolved) Unwrap() error { return u.err }

// resolves holds the resolver r to what it could before. The question that needs no network comes
// first, so that a cut line cannot hide its failure behind the other one's.
func (e DebsEnv) resolves(ctx context.Context, r resolver, could ability) error {
	if could.Root {
		if err := e.Root(ctx, r.addr); err != nil {
			return &unresolved{what: "`. SOA`", err: err, needsLine: !e.localRoot(r.conf)}
		}
	}
	if could.Name {
		if err := e.Name(ctx, r.addr); err != nil {
			return &unresolved{what: "a new name", err: err, needsLine: true}
		}
	}
	return nil
}

// localRoot says whether the configuration of a resolver holds the local root zone. A file that
// does not read counts as without it, which only ever makes the judgement gentler.
func (e DebsEnv) localRoot(conf string) bool {
	b, err := readNoLink(filepath.Join(e.ConfDir, conf), 1<<20)
	return err == nil && unbound.HasRootBlock(b)
}
