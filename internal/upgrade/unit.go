package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/verify"
)

// ctrlz-upgrade.service (p7-admin-ops 10.3): the root one-shot that the path unit starts when the agent
// has written /var/lib/ctrlz/upgrade/request. The agent holds no install right (R16): it can only ask
// for a bundle the owner signed offline, newer than the running one, which the existing upgrade path
// verifies again from the root-owned verifier and root.json. Everything the agent wrote is data:
// the request and the stored NodeConfig (zone and address to ask the SOA for) are all of it that is read, and
// both are read without following a link, without blocking and with a size bound.

// Production paths of the unit.
const (
	// DefaultRequestBase is the agent's state directory; the request is DefaultRequestBase/upgrade/request.
	DefaultRequestBase = "/var/lib/ctrlz"
	// DefaultResult is where the unit leaves what it did, for the agent to report. The directory is root's
	// and the agent's group may pass through it, so the agent reads this one name and lists nothing.
	DefaultResult = DefaultKeep + "/result.json"
	// DefaultStarts is the unit's own count of its starts, one Unix time a line.
	DefaultStarts = DefaultKeep + "/starts"
	// DefaultNodeBin is the binary the node's units run.
	DefaultNodeBin = "/usr/local/bin/ctrlz-node"
	// DefaultConfigDir and DefaultAgentConf are what dns and the agent start from.
	DefaultConfigDir = "/var/lib/ctrlz/config"
	DefaultAgentConf = "/etc/ctrlz/agent.conf"
)

// The numbers of the spec (D31).
const (
	// WatchSeconds is how long the new build is watched, one look a second.
	WatchSeconds = 60
	// ServedWithin is how many of the last seconds must show DNS and the Unbounds up.
	ServedWithin = 10
	// MaxStartsPerHour is how many times the unit does anything in an hour. Systemd's own start limit is
	// turned off in the unit file because a limit that is hit leaves the path unit failed for good, which
	// is a node that never upgrades again; this one only refuses.
	MaxStartsPerHour = 10
	maxRequestBytes  = 32
)

// The states of result.json. The agent maps them onto NodeUpgradeState.
const (
	StateRunning    = "running"
	StateOK         = "ok"
	StateRolledBack = "rolled_back"
	StateFailed     = "failed"
	StateRefused    = "refused"
)

// Result is /var/lib/ctrlz-upgrade/result.json (root, 0644). Error is a short word, printable ASCII,
// that the agent forwards to the panel as it is.
type Result struct {
	Target uint64 `json:"target"`
	State  string `json:"state"`
	Error  string `json:"error,omitempty"`
	At     int64  `json:"at"`
}

// The words of Result.Error.
const (
	ErrBadRequest     = "bad_request"
	ErrRateLimit      = "rate_limit"
	ErrNoInstall      = "no_install"
	ErrNotAbove       = "not_above"
	ErrBelowFloor     = "below_floor"
	ErrFailedBefore   = "failed_before"
	ErrNoBundle       = "no_bundle"
	ErrVerify         = "verify"
	ErrApply          = "apply"
	ErrUnitFailed     = "unit_failed"
	ErrNotServing     = "not_serving"
	ErrAgent          = "agent"
	ErrSOA            = "soa"
	ErrNoKeptCopy     = "no_kept_copy"
	ErrKeptCopy       = "kept_copy"
	ErrRollbackClosed = "rollback_closed"
	ErrRollbackFailed = "rollback_failed"
	ErrManual         = "manual"
	ErrInterrupted    = "interrupted"
	// ErrNoNote is a start that could not write its note of the run, so nothing was touched. It says
	// nothing about the version: the agent asks again after a pause (nodeupgrade.Transient).
	ErrNoNote = "no_note"
	// ErrPolicy is a build that refuses a part of the node's policy that the installed one
	// reads (policy.go). The agent does not ask for that version again by itself.
	ErrPolicy = "policy"
)

// UnitEnv is where things are for the unit and for `ctrlz-node rollback`.
type UnitEnv struct {
	Env
	// KeepDir is /var/lib/ctrlz-upgrade; the kept copies are KeepDir/node/<version>.
	KeepDir string
	// RequestBase holds the agent's upgrade/ directory.
	RequestBase string
	// StartsFile is root's (the result and the note of a run are Env's).
	StartsFile string
	// Proc is /proc and NodeBin the binary dns and the agent must run once the new build is in.
	Proc, NodeBin string
	// ConfigDir and AgentConf are what Serving reads.
	ConfigDir, AgentConf string
	// Serving says which zone and address the node answers on; nil reads the disk. Units says what
	// systemd thinks of one unit; nil asks systemctl through the Runner. RunsNew says process pid runs
	// the new binary; nil reads Proc. SOA asks one question of the zone; nil asks over the network.
	Serving func() (Serving, error)
	Units   func(ctx context.Context, unit string) (UnitState, error)
	RunsNew func(pid int) bool
	SOA     func(ctx context.Context, network, addr, zone string) error
	// DNSPort is the port dns answers on, "53".
	DNSPort string
	// Watch is the number of looks, ServedWithin the tail that must show DNS up. Sleep waits a second
	// between looks, Now is the clock of result.json and of the start count.
	Watch, ServedWithin int
	Sleep               func(time.Duration)
	Now                 func() time.Time
}

// DefaultUnit is the production setup.
func DefaultUnit() UnitEnv {
	return UnitEnv{
		Env: Default(), KeepDir: DefaultKeep, RequestBase: DefaultRequestBase, StartsFile: DefaultStarts,
		Proc: "/proc", NodeBin: DefaultNodeBin, ConfigDir: DefaultConfigDir, AgentConf: DefaultAgentConf, DNSPort: "53",
		Watch: WatchSeconds, ServedWithin: ServedWithin, Sleep: time.Sleep, Now: time.Now,
	}
}

// RunUnit is the subcommand `ctrlz-node upgrade-unit`, with the signal handling of Run.
func RunUnit() int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return DefaultUnit().Run(ctx)
}

func (u UnitEnv) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func (u UnitEnv) sleep(d time.Duration) {
	if u.Sleep != nil {
		u.Sleep(d)
		return
	}
	time.Sleep(d)
}

// takeRequest opens the request without following a link, reads it and removes it. present is false when
// there is no request (the path unit fired for a file a previous run already took). A request that is
// not the one exact form comes back as an error with present true, and is removed all the same: left in
// place, it would start the unit again at once.
func (u UnitEnv) takeRequest() (v uint64, present bool, err error) {
	dir, derr := verify.OpenPlainDir(u.RequestBase, "upgrade")
	if derr != nil {
		if errors.Is(derr, os.ErrNotExist) {
			return 0, false, nil
		}
		// The directory is a link or a file: the agent's state is not what it should be. A link is
		// removed (as a link, never followed): the path unit's PathExists follows it, so a link left
		// in place would start this unit again the moment it ends, for ever. A file or a pipe in
		// its place holds no request and starts nothing.
		u.dropLinkedDir()
		return 0, true, errors.New("the request directory is not a plain directory")
	}
	defer dir.Close()
	f, ferr := openRegular(dir, "request")
	if errors.Is(ferr, os.ErrNotExist) {
		return 0, false, nil
	}
	// Whatever is there is removed once it was looked at: Remove unlinks a link and does not follow it,
	// and RemoveAll takes a directory the agent put there with it.
	defer dir.RemoveAll("request")
	if ferr != nil {
		return 0, true, errors.New("the request cannot be opened")
	}
	defer f.Close()
	fi, serr := f.Stat()
	if serr != nil || !fi.Mode().IsRegular() || fi.Size() > maxRequestBytes {
		return 0, true, errors.New("the request is not a small regular file")
	}
	b, rerr := io.ReadAll(io.LimitReader(f, maxRequestBytes+1))
	if rerr != nil || len(b) > maxRequestBytes {
		return 0, true, errors.New("the request cannot be read")
	}
	v, perr := ParseRequest(b)
	if perr != nil {
		return 0, true, perr
	}
	return v, true, nil
}

// ParseRequest is the one exact form: "node <n>\n", n a decimal number without a sign or a leading zero.
// The agent writes it with FormatRequest, and nothing else is a request.
func ParseRequest(b []byte) (uint64, error) {
	s, ok := strings.CutPrefix(string(b), "node ")
	if !ok {
		return 0, errors.New("the request is not the one exact form")
	}
	s, ok = strings.CutSuffix(s, "\n")
	if !ok || s == "" || s[0] == '0' || strings.Trim(s, "0123456789") != "" {
		return 0, errors.New("the request is not the one exact form")
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, errors.New("the request is not the one exact form")
	}
	return n, nil
}

// FormatRequest is the request of version v.
func FormatRequest(v uint64) []byte { return []byte("node " + strconv.FormatUint(v, 10) + "\n") }

// countStart records this start and says whether it is within MaxStartsPerHour. The file is root's, in
// the root-owned directory; every start that found a request counts, the refused ones too, so a
// flood of requests costs one line each and nothing else.
func (u UnitEnv) countStart(now time.Time) bool {
	b, _ := readNoLink(u.StartsFile, 4<<10)
	cut := now.Add(-time.Hour).Unix()
	var keep []string
	for _, l := range strings.Split(string(b), "\n") {
		if n, err := strconv.ParseInt(strings.TrimSpace(l), 10, 64); err == nil && n > cut && n <= now.Unix()+60 {
			keep = append(keep, strconv.FormatInt(n, 10))
		}
	}
	keep = append(keep, strconv.FormatInt(now.Unix(), 10))
	ok := len(keep) <= MaxStartsPerHour
	if len(keep) > 4*MaxStartsPerHour {
		keep = keep[len(keep)-4*MaxStartsPerHour:]
	}
	// A failed write does not stop the upgrade: the limit is a brake on a loop, and a disk that cannot
	// take 100 bytes will fail the install by itself.
	_ = (XrayEnv{}).writeAtomic(u.StartsFile, []byte(strings.Join(keep, "\n")+"\n"), 0o600)
	return ok
}

// dropLinkedDir removes /var/lib/ctrlz/upgrade when it is a link. It unlinks the link itself through a
// handle on the base directory and reads nothing behind it.
func (u UnitEnv) dropLinkedDir() {
	root, err := os.OpenRoot(u.RequestBase)
	if err != nil {
		return
	}
	defer root.Close()
	if fi, err := root.Lstat("upgrade"); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		_ = root.Remove("upgrade")
	}
}

// keepsRecord says result.json holds the bad end of a real target, which a request that names no target
// must not erase: the agent holds back from asking again for that version by reading it.
func (u UnitEnv) keepsRecord() bool {
	b, _ := readNoLink(u.ResultFile, 4<<10)
	var r Result
	return json.Unmarshal(b, &r) == nil && r.Target != 0 && (r.State == StateRolledBack || r.State == StateFailed)
}

// done writes the result of this start and returns the exit code: 0 for a node that runs the new build or
// is back on the old one, 1 for a request refused or a build left as it is.
func (u UnitEnv) done(v uint64, state, word string) int {
	if v != 0 || !u.keepsRecord() {
		u.writeResult(Result{Target: v, State: state, Error: word, At: u.now().Unix()})
	}
	fmt.Fprintf(u.Stderr, "ctrlz-upgrade: version %d: %s %s\n", v, state, word)
	if state == StateOK || state == StateRolledBack {
		return 0
	}
	return 1
}

// end is done for the last result of a run that had a note: the note goes after the result, so a cut
// between the two is resumed into the same end.
func (u UnitEnv) end(v uint64, state, word string) int {
	code := u.done(v, state, word)
	u.clearInflight()
	return code
}

// Run handles one start of the unit and returns the exit code.
func (u UnitEnv) Run(ctx context.Context) int {
	if u.Geteuid() != 0 {
		fmt.Fprintln(u.Stderr, "ctrlz-upgrade: "+ErrNotRoot.Error())
		return 1
	}
	// The lock first: an operator's `upgrade` or `rollback` may be running, and what it leaves
	// (the floor, the running version, the kept copies) is what this run must read.
	unlock, err := u.lockNode(ctx, true)
	if err != nil {
		fmt.Fprintf(u.Stderr, "ctrlz-upgrade: %v\n", err)
		// The path unit starts this unit again at once while a note of a cut run is there. A lock that
		// cannot be taken must not turn that into a spin that trips the path unit's trigger limit
		// (which fails it, and with it every later request).
		if _, noted := u.readInflight(); noted && ctx.Err() == nil {
			u.sleep(10 * time.Second)
		}
		return 1
	}
	defer unlock()

	// A run that was cut comes before anything the agent asked for.
	resumedCode, resumed, stop := u.resume(ctx)
	if stop {
		return resumedCode
	}

	v, present, rerr := u.takeRequest()
	if !present {
		if resumed {
			return resumedCode
		}
		return 0
	}
	now := u.now()
	// Every start that found something counts, a request that does not parse and a link in place of
	// the directory too: with systemd's own limit off this count is the only brake on a loop.
	within := u.countStart(now)
	if rerr != nil {
		return u.done(0, StateRefused, ErrBadRequest)
	}
	if !within {
		return u.done(v, StateRefused, ErrRateLimit)
	}
	running, err := u.Installed()
	if err != nil {
		return u.done(v, StateRefused, ErrNoInstall)
	}
	floor, err := u.Floor()
	if err != nil {
		return u.done(v, StateRefused, ErrNoInstall)
	}
	switch {
	case v <= running:
		return u.done(v, StateRefused, ErrNotAbove)
	case v < floor:
		return u.done(v, StateRefused, ErrBelowFloor)
	case u.isFailed(v):
		return u.done(v, StateRefused, ErrFailedBefore)
	}

	// Read before anything changes: the zone and the address are the old build's view of the node, which
	// is what the new one must serve.
	sv, serr := u.serving()
	// The way back is promised, so it must be possible to finish it after a cut: without the note,
	// nothing could.
	if err := u.setInflight(inflight{Phase: phaseApply, From: running, To: v}); err != nil {
		fmt.Fprintf(u.Stderr, "ctrlz-upgrade: the note of the run was not written: %v\n", err)
		// The rename may have happened and only the sync of the directory failed (P7C2N-r3-5). A note
		// left behind would start this unit again at once and be resumed into FAILED interrupted, a word
		// that blocks the target, for a run that never began.
		u.clearInflight()
		return u.done(v, StateRefused, ErrNoNote)
	}
	u.writeResult(Result{Target: v, State: StateRunning, At: now.Unix()})

	if err := u.install(ctx, v, floor); err != nil {
		switch {
		case errors.Is(err, errNoBundle):
			return u.end(v, StateRefused, ErrNoBundle)
		case errors.Is(err, errApply):
			return u.afterBadApply(ctx, v, running)
		case ctx.Err() != nil:
			return u.end(v, StateFailed, ErrInterrupted)
		case errors.Is(err, errPolicy):
			return u.end(v, StateRefused, ErrPolicy)
		}
		return u.end(v, StateRefused, ErrVerify)
	}
	return u.judgeNew(ctx, v, running, sv, serr)
}

// afterBadApply is what follows an apply.sh that failed or was stopped. Past keep_copy both kept copies
// are whole (the new one is made before the host changes, and the old one is pruned only at the very
// end), and everything after it may have changed the host: binaries, units, files, so the node can run
// a mix of the two builds, with the units restarted on it. The way back is the one of a build that
// fails its watch. Before keep_copy nothing of the host changed and there is nothing to undo.
func (u UnitEnv) afterBadApply(ctx context.Context, v, running uint64) int {
	if isDir(u.keptDir(v)) && isDir(u.keptDir(running)) {
		return u.rolledBack(ctx, v, running, false, ErrApply)
	}
	return u.end(v, StateFailed, ErrApply)
}

func isDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}

// judgeNew is the 60 s watch of the new build and what follows it (steps 3 and 4).
func (u UnitEnv) judgeNew(ctx context.Context, v, running uint64, sv Serving, serr error) int {
	samples, werr := u.watch(ctx, sv)
	if werr != nil {
		// The note stays: the next start of the unit (boot, or the next request) watches again and
		// judges. Rolling back here would be a verdict that nobody watched for.
		return u.done(v, StateFailed, ErrInterrupted)
	}
	switch Judge(samples, u.servedWithin()) {
	case VerdictOK:
		if serr != nil || u.checkSOA(ctx, sv) != nil {
			return u.end(v, StateFailed, ErrSOA)
		}
		return u.end(v, StateOK, "")
	case VerdictAgent:
		return u.end(v, StateFailed, ErrAgent)
	case VerdictUnitFailed:
		return u.rolledBack(ctx, v, running, true, ErrUnitFailed)
	default:
		return u.rolledBack(ctx, v, running, false, ErrNotServing)
	}
}

// rolledBack is step 4: the rollback, and the result it ends in.
func (u UnitEnv) rolledBack(ctx context.Context, from, to uint64, bySelf bool, word string) int {
	// The count of resumes goes on across the change of phase, or a rollback that keeps failing would
	// start again from zero at every resume.
	note := inflight{Phase: phaseRollback, From: from, To: to, BySelf: bySelf, Word: word}
	if cur, ok := u.readInflight(); ok {
		note.Tries = cur.Tries
	}
	// A failed write leaves the note of the install, which resumes into the same rollback.
	if err := u.setInflight(note); err != nil {
		fmt.Fprintf(u.Stderr, "ctrlz-upgrade: the note of the rollback was not written: %v\n", err)
	}
	// The rollback is a way back that was promised, and an interrupt must not cancel it: a command
	// started on a cancelled context never starts.
	if err := u.rollbackTo(context.WithoutCancel(ctx), from, to, bySelf); err != nil {
		// apply.sh rollback ran and failed part way, so the host may hold a mix of the two builds: the note
		// stays and the next start (the path unit starts one at once) tries the way back again, up to
		// maxResumes times. The other refusals changed nothing, and trying again cannot change their answer.
		if errors.Is(err, errRollbackApply) && note.Tries < maxResumes {
			return u.done(from, StateFailed, ErrRollbackFailed)
		}
		return u.end(from, StateFailed, rollbackWord(err))
	}
	return u.end(from, StateRolledBack, word)
}

// resume finishes a run that was cut (inflight.go). found says there was a note; stop says it is still
// there after this call, because the run was interrupted again, and nothing more may be done.
func (u UnitEnv) resume(ctx context.Context) (code int, found, stop bool) {
	f, ok := u.readInflight()
	if !ok {
		return 0, false, false
	}
	fmt.Fprintf(u.Stderr, "ctrlz-upgrade: finishing a run that was cut (%s, %d to %d, start %d)\n", f.Phase, f.From, f.To, f.Tries+1)
	running, err := u.Installed()
	if err != nil {
		return u.end(f.To, StateRefused, ErrNoInstall), true, false
	}
	// A note that was resumed over and over and never settled is given up: the path unit starts the unit
	// again as long as a note exists, and the host is not going to get better by a fourth watch.
	if f.Tries >= 2*maxResumes {
		return u.giveUp(ctx, f, running), true, false
	}
	// A cut may have come after the last result and before the note was removed: what was already
	// reported is not judged a second time, since a second watch can come to another verdict than the one
	// the panel has seen. This runs before the count is written, so a count that cannot be written
	// cannot replace a result that was already reported (P7C2N4-r1-1, r1-5).
	if f.Phase == phaseApply && running == f.To {
		if code, ok := u.reported(f.To); ok {
			u.clearInflight()
			return code, true, false
		}
	}
	f.Tries++
	if err := u.setInflight(f); err != nil {
		// The count is the only brake on the loop that the path unit drives. With a count that cannot be
		// kept, anything that stops and starts the node's units would run for ever on a full or read-only
		// disk, so nothing that changes the host runs: the run ends (P7C2N-r3-2, r3-5).
		fmt.Fprintf(u.Stderr, "ctrlz-upgrade: the count of the resume was not written: %v\n", err)
		from, word := f.To, ErrInterrupted
		if f.Phase == phaseRollback {
			from, word = f.From, ErrRollbackFailed
		}
		code = u.end(from, StateFailed, word)
		// A note that cannot be removed either would start this unit at once again: wait, as the lock
		// branch of Run does, so that the loop costs nothing.
		_, still := u.readInflight()
		if still {
			u.sleep(10 * time.Second)
		}
		return code, true, still
	}
	switch f.Phase {
	case phaseApply:
		switch {
		case running == f.To:
			// What was already reported was dealt with above, before the count was written.
			// apply.sh wrote node.running, which it does last: the build is in and was never judged.
			sv, serr := u.serving()
			u.writeResult(Result{Target: f.To, State: StateRunning, At: u.now().Unix()})
			code = u.judgeNew(ctx, f.To, f.From, sv, serr)
		case isDir(u.keptDir(f.To)) && isDir(u.keptDir(f.From)):
			code = u.rolledBack(ctx, f.To, f.From, false, ErrApply)
		default:
			// Cut before keep_copy: the host was not changed.
			code = u.end(f.To, StateFailed, ErrInterrupted)
		}
	default: // phaseRollback
		// node.running alone says nothing: after a bad apply.sh upgrade it never left the version that the
		// rollback restores, so it names the target before the rollback has done anything (P7C2N-r3-1,
		// r3-3). The last thing apply.sh rollback does is remove the kept copy of the version it leaves,
		// and that is what shows it got to its end; a cut before that runs the script again, which is
		// idempotent.
		if running == f.To && !isDir(u.keptDir(f.From)) {
			// apply.sh rollback got to its last step; only the result was missing.
			code = u.end(f.From, StateRolledBack, f.Word)
		} else {
			code = u.rolledBack(ctx, f.From, f.To, f.BySelf, f.Word)
		}
	}
	_, still := u.readInflight()
	return code, true, still
}

// giveUp ends a note that was resumed 2*maxResumes times. A build that was installed and never judged is
// not kept on the strength of that: six cut watches in a row are a sign that the build hurts the host, so
// it goes back when the way back exists. The rollback is tried once more (its own count is already past
// its bound, so a failure ends the run) (P7C2N-r3-4).
func (u UnitEnv) giveUp(ctx context.Context, f inflight, running uint64) int {
	if f.Phase == phaseRollback {
		return u.end(f.From, StateFailed, ErrRollbackFailed)
	}
	if running == f.To {
		if code, ok := u.reported(f.To); ok {
			u.clearInflight()
			return code
		}
	}
	if isDir(u.keptDir(f.To)) && isDir(u.keptDir(f.From)) {
		// The rollback's note must leave it one resume: apply.sh rollback replaces binaries, units and
		// files, so a cut inside it that was given up at once would leave a mix of the two builds. The
		// count 2*maxResumes-1 is past maxResumes, so a failure of this rollback still ends the run, and
		// one resume after a cut is the most it gets (P7C2N4-r1-4).
		f.Tries = 2*maxResumes - 1
		_ = u.setInflight(f)
		return u.rolledBack(ctx, f.To, f.From, false, ErrInterrupted)
	}
	return u.end(f.To, StateFailed, ErrInterrupted)
}

// reported says result.json already holds the end of a run of version v that was installed: OK, or a
// FAILED that keeps the build (soa, agent). A FAILED interrupted is not an end, it is the watch that was
// cut, and the run is not over.
func (u UnitEnv) reported(v uint64) (code int, ok bool) {
	b, _ := readNoLink(u.ResultFile, 4<<10)
	var r Result
	if json.Unmarshal(b, &r) != nil || r.Target != v {
		return 0, false
	}
	switch {
	case r.State == StateOK:
		return 0, true
	case r.State == StateFailed && (r.Error == ErrSOA || r.Error == ErrAgent):
		return 1, true
	}
	return 0, false
}

func (u UnitEnv) servedWithin() int {
	if u.ServedWithin > 0 {
		return u.ServedWithin
	}
	return ServedWithin
}

func (u UnitEnv) serving() (Serving, error) {
	if u.Serving != nil {
		return u.Serving()
	}
	return servingFromDisk(u.ConfigDir, u.AgentConf)
}

func (u UnitEnv) unitState(ctx context.Context, name string) (UnitState, error) {
	if u.Units != nil {
		return u.Units(ctx, name)
	}
	return systemctlShow(ctx, u.Runner, name)
}

func (u UnitEnv) runsNew(pid int) bool {
	if u.RunsNew != nil {
		return u.RunsNew(pid)
	}
	return runsBinary(u.Proc, pid, u.NodeBin)
}

// sample is one look at the units.
func (u UnitEnv) sample(ctx context.Context, sv Serving) Sample {
	var s Sample
	s.UnboundsUp = true
	units := []string{"ctrlz-dns.service", "ctrlz-unbound.service"}
	if sv.Free {
		units = append(units, "ctrlz-unbound-free.service")
	}
	for _, name := range units {
		st, err := u.unitState(ctx, name)
		if err != nil {
			// A unit that cannot be read is not running as far as anyone can tell, and not failed by
			// itself either: systemd said nothing.
			if name == "ctrlz-dns.service" {
				s.DNSNew = false
			} else {
				s.UnboundsUp = false
			}
			continue
		}
		if st.failedByItself() {
			s.Failed = append(s.Failed, strings.TrimSuffix(name, ".service"))
		}
		if name == "ctrlz-dns.service" {
			s.DNSNew = st.running() && u.runsNew(st.MainPID)
		} else if !st.running() {
			s.UnboundsUp = false
		}
	}
	if st, err := u.unitState(ctx, "ctrlz-agent.service"); err == nil {
		s.AgentBad = st.failedByItself()
		s.AgentNew = st.running() && u.runsNew(st.MainPID)
	}
	return s
}

// watch looks once a second for the whole budget (D31: 60 s).
func (u UnitEnv) watch(ctx context.Context, sv Serving) ([]Sample, error) {
	n := u.Watch
	if n <= 0 {
		n = WatchSeconds
	}
	out := make([]Sample, 0, n)
	for i := 0; i < n; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out = append(out, u.sample(ctx, sv))
		if i < n-1 {
			u.sleep(time.Second)
		}
	}
	return out, nil
}

// checkSOA asks for the SOA of the zones on DNS_IP over UDP and over TCP; one answer of each is enough, and
// each gets three tries a second apart, because the listeners may still be binding when the units were
// seen running. A try asks every zone and a network passes on the first zone that answers: during a
// domain change the list holds the retired zone too and says which is which nowhere, and the check needs
// a zone dns serves, not the current one. A failure here keeps the new build and reports FAILED: a
// network decides it, and nothing a network decides rolls a build back.
func (u UnitEnv) checkSOA(ctx context.Context, sv Serving) error {
	var zones []string
	for _, z := range sv.Zones {
		if z != "" {
			zones = append(zones, z)
		}
	}
	if len(zones) == 0 || !sv.DNS.IsValid() {
		return errors.New("no zone to ask for")
	}
	port := u.DNSPort
	if port == "" {
		port = "53"
	}
	probe := u.SOA
	if probe == nil {
		probe = soaProbe
	}
	for _, network := range []string{"udp", "tcp"} {
		var last error
		for try := 0; try < 3; try++ {
			for _, z := range zones {
				if last = probe(ctx, network, hostPort(sv.DNS, port), z); last == nil {
					break
				}
			}
			if last == nil {
				break
			}
			u.sleep(time.Second)
		}
		if last != nil {
			return last
		}
	}
	return nil
}
