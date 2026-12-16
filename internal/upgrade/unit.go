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
// the request, and nothing else of it, is read, and it is read without following a link.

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
)

// UnitEnv is where things are for the unit and for `ctrlz-node rollback`.
type UnitEnv struct {
	Env
	// KeepDir is /var/lib/ctrlz-upgrade; the kept copies are KeepDir/node/<version>.
	KeepDir string
	// RequestBase holds the agent's upgrade/ directory.
	RequestBase string
	// ResultFile and StartsFile are root's.
	ResultFile, StartsFile string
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
		Env: Default(), KeepDir: DefaultKeep, RequestBase: DefaultRequestBase, ResultFile: DefaultResult, StartsFile: DefaultStarts,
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
		// The directory is a link or a file: the agent's state is not what it should be, and there is
		// nothing here that may be removed safely.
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

func (u UnitEnv) writeResult(r Result) {
	b, err := json.Marshal(r)
	if err != nil {
		return
	}
	if err := (XrayEnv{}).writeAtomic(u.ResultFile, append(b, '\n'), 0o644); err != nil {
		fmt.Fprintf(u.Stderr, "ctrlz-upgrade: result.json was not written: %v\n", err)
	}
}

// Run handles one start of the unit and returns the exit code: 0 for a node that runs the new build or
// is back on the old one, 1 for a request refused or a build left as it is.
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
		return 1
	}
	defer unlock()

	v, present, rerr := u.takeRequest()
	if !present {
		return 0
	}
	now := u.now()
	done := func(state, word string) int {
		u.writeResult(Result{Target: v, State: state, Error: word, At: u.now().Unix()})
		fmt.Fprintf(u.Stderr, "ctrlz-upgrade: version %d: %s %s\n", v, state, word)
		if state == StateOK || state == StateRolledBack {
			return 0
		}
		return 1
	}
	if rerr != nil {
		v = 0
		return done(StateRefused, ErrBadRequest)
	}
	if !u.countStart(now) {
		return done(StateRefused, ErrRateLimit)
	}
	running, err := u.Installed()
	if err != nil {
		return done(StateRefused, ErrNoInstall)
	}
	floor, err := u.Floor()
	if err != nil {
		return done(StateRefused, ErrNoInstall)
	}
	switch {
	case v <= running:
		return done(StateRefused, ErrNotAbove)
	case v < floor:
		return done(StateRefused, ErrBelowFloor)
	case u.isFailed(v):
		return done(StateRefused, ErrFailedBefore)
	}

	// Read before anything changes: the zone and the address are the old build's view of the node, which
	// is what the new one must serve.
	sv, serr := u.serving()
	u.writeResult(Result{Target: v, State: StateRunning, At: now.Unix()})

	if err := u.install(ctx, v, floor); err != nil {
		switch {
		case errors.Is(err, errNoBundle):
			return done(StateRefused, ErrNoBundle)
		case errors.Is(err, errApply):
			// apply.sh failed part way: the host may be half changed, and the version file was not
			// written. Nothing is rolled back here, because the kept copy of the old build is what
			// the failed run was about to replace and what is on disk now is not known.
			return done(StateFailed, ErrApply)
		case ctx.Err() != nil:
			return done(StateFailed, ErrInterrupted)
		}
		return done(StateRefused, ErrVerify)
	}

	samples, werr := u.watch(ctx, sv)
	if werr != nil {
		return done(StateFailed, ErrInterrupted)
	}
	switch Judge(samples, u.servedWithin()) {
	case VerdictOK:
		if serr != nil || u.checkSOA(ctx, sv) != nil {
			return done(StateFailed, ErrSOA)
		}
		return done(StateOK, "")
	case VerdictAgent:
		return done(StateFailed, ErrAgent)
	case VerdictUnitFailed:
		return u.rolledBack(ctx, v, running, true, ErrUnitFailed, done)
	default:
		return u.rolledBack(ctx, v, running, false, ErrNotServing, done)
	}
}

// rolledBack is step 4: the rollback, and the result it ends in.
func (u UnitEnv) rolledBack(ctx context.Context, from, to uint64, bySelf bool, word string, done func(state, word string) int) int {
	// The rollback is a way back that was promised, and an interrupt must not cancel it: a command
	// started on a cancelled context never starts.
	if err := u.rollbackTo(context.WithoutCancel(ctx), from, to, bySelf); err != nil {
		return done(StateFailed, rollbackWord(err))
	}
	return done(StateRolledBack, word)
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

// checkSOA asks for the SOA of the zone on DNS_IP over UDP and over TCP; one answer of each is enough, and
// each gets three tries a second apart, because the listeners may still be binding when the units were
// seen running. A failure here keeps the new build and reports FAILED: a network decides it, and nothing a
// network decides rolls a build back.
func (u UnitEnv) checkSOA(ctx context.Context, sv Serving) error {
	if sv.Zone == "" || !sv.DNS.IsValid() {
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
			if last = probe(ctx, network, hostPort(sv.DNS, port), sv.Zone); last == nil {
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
