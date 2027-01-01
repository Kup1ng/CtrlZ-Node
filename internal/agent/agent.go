// Package agent is the agent role: the node's side of the panel link (p4-nodes
// 7.1 and 7.3). It holds the Control stream to the hub, applies the config log
// through the store, runs the table writer for pushed zone tables, keeps the facts
// that decide the free DNS path, hands all of it to the dns process over the
// agent socket, probes the other nodes, and looks after the host: the two Unbound
// processes, the nftables table, chrony and the checks of 7.3.
//
// The agent never serves a query. Everything a client sees comes from dns, which
// keeps its last image when the agent is away.
//
// Where each rule of SC 8a.11 is kept:
//   - L10, Heartbeats beside other traffic: package control (one writer, a due
//     Heartbeat before everything, bounded drop queues), uploads in package upload
//     on a connection of their own.
//   - L11, the receive loop: package control reads only; this package supplies the
//     callbacks. The push worker is the table writer (push.Writer serialises it
//     with Apply's SetMembership); the log worker is the only caller of Apply; a
//     HeadNotice only raises highHead.
//   - L6, transfers apart from Control: three connections (hubconn.Role).
package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/zone"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/bundles"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/conf"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/control"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/freefacts"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/hubconn"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/nft"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/nodeupgrade"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/probe"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/rootzone"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/spooler"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/telem"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/transfer"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/upload"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/zonekeys"
	"github.com/Kup1ng/CtrlZ-Node/internal/catalog"
	"github.com/Kup1ng/CtrlZ-Node/internal/enroll"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/apply"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/blobfetch"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/nodecfg"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/push"
)

// Config is what the agent needs to run. Production fills it from agent.conf and
// the real system (FromEnv); tests fill it with fakes.
type Config struct {
	// Root is /var/lib/ctrlz.
	Root string
	// Conf is the parsed /etc/ctrlz/agent.conf, and ConfPath its path (the store
	// reads dns_bind_ip from it for the Plain-only fallback).
	Conf     conf.Agent
	ConfPath string
	// SockPath is /run/ctrlz/agent.sock; SockGroup its group ("ctrlz"); PeerCheck the
	// SO_PEERCRED check (sock.UIDCheck of ctrlz-dns).
	SockPath, SockGroup string
	PeerCheck           sock.PeerCheck
	// Version is the node version reported in the Heartbeat.
	Version string

	// Identity holds the node key and certificate and the hub pin. Dial makes a
	// connection for a role; tests give the fake hub's.
	Identity *hubconn.Identity
	Dial     func(role hubconn.Role) (*grpc.ClientConn, error)
	// TrustRoot is the root of trust for heads and pushes.
	TrustRoot func() (*signv1.Root, error)
	// RootChanged tells the holder of TrustRoot's cache that keys/root.json was replaced by a
	// root rotation (p6-ops 4.2), so the next TrustRoot call reads the new file. Nil for a
	// TrustRoot that does not cache.
	RootChanged func()
	// The files of the P6 bundle parts, each with its production default: the bundles directory,
	// the root-owned versions directory, the directory of root.zone and the dns-root-data files.
	// A test gives its own so that nothing outside its temporary directory is read.
	BundlesDir, VersionsDir, RootZoneDir, RootAnchors, RootHints string
	// RebootRequired says whether the host asks for a reboot (/var/run/reboot-required); nil reads
	// the file. OSVersion is the string of the host's release, nil reads /etc/os-release.
	RebootRequired func() bool
	OSVersion      func() string
	// PanelDeny are the panel's addresses as the Xray finalRules get them, so that the
	// chains of nftables refuse the same ones (p4b-proxy 5.5). The nftables lookup of its own
	// asks another resolver and keeps only the latest answer. Nil where no Xray runs.
	PanelDeny func() []netip.Addr

	Runner sysx.Runner
	Files  sysx.Files
	// RunRoom asks for the room of /run, where dns has its socket directory
	// (freeHeldSpace). Nil does not watch it: a test has no /run of its own to judge.
	RunRoom func() (spooler.Room, error)
	Alert   alert.Alerter
	Now     func() time.Time
	// Elapsed is the time that has passed since the agent was made, on a clock that no
	// step moves. The ages that gate what the node serves and says are read from it: no
	// Control stream or ServerTime, the table in use, the wait for the first catalogue
	// set and its resends, the proxy_state that says the proxy listens. Other ages of
	// the agent are differences of two readings of Now, which hold under a step only
	// because time.Now carries a monotonic reading. Nil derives Elapsed from Now.
	Elapsed func() time.Duration

	// Unbound's parameters; zero values take the defaults.
	UnboundIdentified, UnboundFree unbound.Params
	UnboundBinary, UnboundControl  string
	// ConntrackMax is the nf_conntrack_max the agent insists on (T-374 measures it).
	ConntrackMax int
	// SkipHostChecks leaves out the periodic host checks.
	SkipHostChecks bool
	// NoSystem skips Unbound, nftables and chrony (a lab run, and most tests).
	NoSystem bool

	// Parts are the P4b parts (proxy link, Xray manager, block, peer): run with the
	// agent, handed each applied NodeConfig, asked to fill each Heartbeat (parts.go).
	// Faults is the set they raise faults in, and DNS their way to agent.sock; both are
	// made before the parts so that the parts can hold them, and are made here when nil.
	Parts  []Part
	Faults *Faults
	DNS    *DNS
	// NftGuard applies the agent's nftables table and reads it back (p4b-proxy 5.5).
	// The Xray manager reads Check and Changed from it before and while it runs a slot.
	NftGuard *nft.Guard
	// LookupUIDs resolves account names to uids for the proxy chains; nil takes
	// os/user. A test gives its own.
	LookupUIDs func(names ...string) ([]uint32, error)

	// FSHook is a fault-injection point on the node's own disk writes, for tests.
	FSHook func(path string, s fsx.Step) error

	// Tuning, for tests: zero takes the production value.
	HeartbeatEvery    time.Duration
	ServerTimeTimeout time.Duration
	TableEvery        time.Duration
	ProbeEvery        time.Duration
	ProbeTimeout      time.Duration
	CountersPoll      time.Duration
	ActivityEvery     time.Duration
	TransferIdle      time.Duration
	RetryEvery        time.Duration
	// BlobGrace is apply.Config.BlobGrace; zero takes its default. A test shortens it.
	BlobGrace time.Duration
	// RejudgeDelay is apply.Config.RejudgeAfter: zero takes apply.DefaultRejudgeDelay, a
	// negative value makes the second look at refused blobs before New returns (a test).
	RejudgeDelay      time.Duration
	LogPoll           time.Duration
	CutReportAfter    time.Duration // how long an Endpoint is cut before the hub is told, default cutReportAfter
	HostEvery         time.Duration // the host checks and the nftables retry, default 1 minute
	FilterEvery       time.Duration // the host filter check of p6-ops 7.5, default 10 minutes
	UnboundEvery      time.Duration // supervision pass over the two Unbound units, default 10 s
	UnboundStartRetry time.Duration // retry of an Unbound start that did not happen, default 1 minute
	FetchBatch        int           // entries per FetchEntries call, default 200
	HeldBundleGrace   time.Duration // how long a CertBundle may wait for its zone before it alerts, default 30 s
	FirstSetWait      time.Duration // how long the first image of a new node waits for its first catalogue set, default 10 minutes
	HubWatchEvery     time.Duration // how often the agent looks for a lost Control stream, default 5 s
	// LocalAddrs lists the addresses of the host, to check that a new bind address is on a
	// local interface (p4b-proxy 9.1) and to hold the host's packet filter against them
	// (p6-ops 7.5). Nil takes every address for local, which is what a test wants and what
	// lets the filter check excuse no rule by its destination; the boot gives the host's.
	LocalAddrs   func() ([]netip.Addr, error)
	BindEvery    time.Duration // the loop over the bind moves under way, default 5 s
	BindRetry    time.Duration // the retry of an address that was not local, default 30 s
	BindJudge    time.Duration // how long a move may take before bind_error says it failed, default 30 s
	ControlTrace func(*hubv1.NodeMessage)
	ProbeDial    func(ctx context.Context, network, addr string) (net.Conn, error)
	ProbePorts   [2]int // DoT, DoH
}

// Agent is a running agent.
type Agent struct {
	cfg Config
	// partPanics counts the panics of parts that were recovered (parts.go).
	partPanics atomic.Uint64
	now        func() time.Time

	root  *store.Root
	fsw   *fsx.Writer
	push  *push.Writer
	app   *apply.Applier
	ncs   *nodecfg.Store
	zk    *zonekeys.Store
	facts *freefacts.Facts
	free  *telem.FreeCounters
	act   *telem.Activity
	probe *probe.Prober
	srv   *sock.Server
	ctl   *control.Client
	xfer  *transfer.Client
	upl   *upload.Uploader
	// spool is the analytics spool dns writes (p5-analytics 4.5); nil when it could not be opened.
	spool *spooler.Spool
	unb   *unbound.Supervisor
	// bundles and rz are the P6 parts (bundleparts.go), also listed in cfg.Parts.
	bundles *bundles.Manager
	rz      *rootzone.Manager
	nup     *nodeupgrade.Part
	al      alert.Alerter

	// dtest is the rate and the waiting set of the Domain Tests handed to dns (domaintest.go);
	// dtestSend stands in for the socket in a test and is nil in production.
	dtest     domainTests
	dtestSend func(*sock.Msg) bool

	ctlPool, xferPool, uplPool *hubconn.Pool
	self                       zone.NodeID

	// cuts is the Endpoints whose DNS is cut: cutWake wakes the log worker to repair them and
	// cutTell the worker that tells of them (cut.go).
	cuts             cutTracker
	cutWake, cutTell chan struct{}
	// retrySaid is when each failure of a Retry was last reported; the log worker's alone.
	retrySaid map[string]time.Time
	// judgeFailed says that the last second look at refused blobs failed and was alerted;
	// the log worker's alone.
	judgeFailed bool
	// headNews says a HeadNotice raised highHead since the log worker's pass in hand began:
	// no Retry is started over an entry that waits.
	headNews atomic.Bool

	// Facts of the run, all atomics so a Heartbeat reads them under no lock.
	hubLost     bool         // hub_unreachable is raised for the loss of Control; touched only by checkHub
	hubOffset   atomic.Int64 // seconds to add to the node clock to get the hub's (8a.4 Clock)
	lastST      atomic.Int64 // stamp of the last valid ServerTime, 0 before one
	streamUp    atomic.Bool
	downSince   atomic.Int64 // stamp since which no Control stream is open, 0 from the start
	started     time.Time
	highHead    atomic.Uint64
	logWake     chan struct{}
	quarantined atomic.Uint32
	cfgVersion  atomic.Uint64
	// servedVersion is the NodeConfig version dns runs on, which is what the Heartbeat reports
	// (N-r2-1, N-r2-2). It trails cfgVersion while a dns restart is owed, so the hub can tell
	// when the node's new bind addresses are live and judge them. lastApplied is cfgVersion
	// kept under mu, next to dnsRestart, so the two are never read in a mix.
	servedVersion atomic.Uint64
	lastApplied   uint64
	cfgTaken      atomic.Bool // the hub's resend of the stored version has been handed to the parts in this run (they need its Xray fragments)
	role          roleState   // the role-check hold (rolehold.go)
	// freeBindFailed is the last state of the FREE_IP bind dns reported, so the alert is raised and ended once.
	freeBindFailed atomic.Bool
	unbVersion     atomic.Pointer[string]
	dnsStats       atomic.Pointer[statsAt]
	imageAcked     atomic.Pointer[string]
	freeValue      atomic.Pointer[policyv1.FreeDns]
	// The catalogue (catalogpart.go): the manager that fetches and serves the set, the version dns last
	// acknowledged (the Heartbeat's catalog_version), and the gate that holds the first image of a node
	// until its first set is served.
	cat         *catalog.Manager
	catAcked    atomic.Uint64
	catWanted   atomic.Bool
	catGateOpen atomic.Bool
	// catWantedAt is when the log first named a reference (Agent.stamp, 0 before): the wait of
	// the first image runs from there and not from the start of the agent, because a node may wait
	// a long time for its first entry.
	catWantedAt atomic.Int64
	// catRetryAt is when the sweep sends the set again after dns refused it for a reason of its host
	// (unix nanoseconds, 0 for none); catRetries counts the refusals in a row, for the backoff.
	catRetryAt atomic.Int64
	catRetries atomic.Int32
	// imageServed is set when this node has served an image: in this run when one was handed to dns, and
	// across restarts through the marker file (imageServedPath) that the first ImageAck writes. An image
	// on disk proves nothing (Apply writes it before the gate decides, so a held first image is on disk
	// too), and neither does a stored set: a node whose stored set Start cannot serve (a table version
	// its decoder refuses, a fault, a cleaned directory) is still an established node and is never held.
	// imageHeld is set when the gate kept an image back, so the gate releases only what it held.
	imageServed atomic.Bool
	imageHeld   atomic.Bool
	// imageMarked is set once the marker is on disk (or its write is queued), imageMark wakes the writer.
	imageMarked atomic.Bool
	imageMark   chan struct{}
	// imageAckSeq is the applied_seq of the image dns last confirmed it opened and serves
	// from (ImageAck). A revocation ends at this and nowhere earlier: AppliedSeq moves
	// before the image swap, a swap can fail, and dns can fail to open a published image,
	// and in each case the old image, which still serves what the entry changed, is the one
	// the revocation covers.
	imageAckSeq atomic.Uint64
	revPoke     chan struct{} // wakes the sweep when an ack may have ended revocations
	revSave     chan struct{} // wakes the writer of the revocation file
	tablePoke   chan struct{}

	nodeCfg atomic.Pointer[hubv1.NodeConfig] // the latest, without its Xray fragments (nodecfg.Strip)

	mu   sync.Mutex
	revs map[revKey]*policyv1.Revocation
	// revUnsynced are the keys loaded from disk, dated with the node clock before the
	// first ServerTime; rebaseLoadedRevocations moves them into hub time.
	revUnsynced map[revKey]struct{}
	revIDs      int // ids held in revs; a hint that keepRevocation makes exact when a bound is exceeded
	acmes       map[string]*hubv1.AcmeChallenge
	acmeSeq     map[string]uint64 // arrival order, breaks a tie in expiry when the bound is held
	acmeN       uint64
	zoneKeys    []*zonekeys.Cert
	drain       zone.Drain
	drainFor    *zone.Table
	lastPub     map[string]string // the last message published per slot, so only changes are published
	// pubMu orders every publish to dns: build, compare with lastPub and send are one step, so
	// two goroutines can never leave dns holding the older of two messages of a slot.
	pubMu  sync.Mutex
	headOK bool // GetHead has been learned this run
	// vhead and plan belong to the log worker alone (chain.go).
	vhead    signedHead
	plan     *chainPlan
	nftTable nftApplier // the nftables table and the script last applied
	// drainSince is the Unix second the drain started, 0 when not draining.
	drainSince int64
	sysWakeCh  chan struct{}
	// The next four are freeHeldSpace's, which only systemLoop calls.
	diskWatch     roomWatch // the filesystem of the spool
	runWatch      roomWatch // /run
	spoolOverrun  bool
	heldRestartAt time.Time
	// runRestarted is the room /run had before a restart whose effect on it is still to be
	// judged; nil when there is none.
	runRestarted *spooler.Room

	// filterUnread counts the reads of the host ruleset that failed in a row (hostFilter);
	// the system loop alone touches it.
	filterUnread int

	// certMu serialises a CertBundle with the pass that follows each NodeConfig
	// (prune the retired zones' keys, offer the held bundles again). The two arrive
	// on separate workers (L11), so a bundle can run before the NodeConfig that
	// names its zone: it is held under this lock and the NodeConfig's pass, which
	// takes the same lock after it has stored the config, always sees it.
	certMu  sync.Mutex
	pending []*heldBundle
	// zkLost says that a stored bundle did not load and is to be tried again (certMu).
	zkLost bool
	// refusalUnsaid says that the line about a refused zone bundle is still to be
	// written (certMu).
	refusalUnsaid bool
	// zoneDropsSaid and blockDropsSaid are how many dropped CertBundles the lines written
	// so far have counted (the sweep's own).
	zoneDropsSaid, blockDropsSaid uint64
	// dnsKey is what the dns process was started with: "" for the Plain-only
	// fallback, else the bind address of its NodeConfig. When a NodeConfig changes
	// it, dns is restarted (it binds its listeners once, at start).
	dnsKey     string
	dnsRestart atomic.Bool
	// dnsRestarting is true while restartDNSIfDue runs systemctl: dnsRestart is already
	// false then, but dns has not come up on the new bind yet.
	dnsRestarting atomic.Bool
	// owedMu orders the owed-restart marker and the owed flag of a NodeConfig being applied
	// against the removal of the marker after a restart (onNodeConfig, restartDNSIfDue).
	owedMu sync.Mutex
	// cfgApplyMu serialises the applies of a NodeConfig: the config worker and the retry of a
	// bind address that was not local (bindmove.go).
	cfgApplyMu sync.Mutex
	bind       bindState
	bindRun    bindRun
}

// heldBundle is a CertBundle the agent could not take yet and will offer again: no
// NodeConfig names its zone, its leaf is outside its dates by the node clock while
// the certificate held for its names is inside them, or it could not be written.
type heldBundle struct {
	cb *hubv1.CertBundle
	at time.Time
	// alerted says that a bundle of no live zone has been reported after the grace.
	alerted bool
	// sans are the names of a bundle that waits for its dates or for the disk, nil
	// for one that waits for its zone; said and unstored say that the journal has the
	// line about the dates, or about the write.
	sans     []string
	said     bool
	unstored bool
}

// maxHeldBundles bounds the bundles that wait.
const maxHeldBundles = 8

// revKey identifies a revocation: one config_log entry yields several (an
// endpoint kind and a claim kind share its seq, 5.5), so the seq alone does not.
type revKey struct {
	seq  uint64
	kind policyv1.RevocationKind
}

type statsAt struct {
	s  sock.Stats
	at time.Time
}

// New opens the store and builds the agent. It starts nothing: Run does.
func New(cfg Config) (*Agent, error) {
	if cfg.Alert == nil {
		cfg.Alert = alert.Discard{}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Faults == nil {
		cfg.Faults = NewFaults()
	}
	if cfg.DNS == nil {
		cfg.DNS = &DNS{}
	}
	if cfg.Runner == nil || cfg.Files == nil {
		return nil, errors.New("agent: a Runner and Files are required")
	}
	if cfg.Identity == nil || cfg.Dial == nil || cfg.TrustRoot == nil {
		return nil, errors.New("agent: an Identity, a Dial and a TrustRoot are required")
	}
	if cfg.PeerCheck == nil {
		return nil, errors.New("agent: a peer check for the agent socket is required")
	}
	a := &Agent{cfg: cfg, now: cfg.Now, al: cfg.Alert, logWake: make(chan struct{}, 1), cutWake: make(chan struct{}, 1), cutTell: make(chan struct{}, 1), tablePoke: make(chan struct{}, 1), revPoke: make(chan struct{}, 1), revSave: make(chan struct{}, 1), imageMark: make(chan struct{}, 1), sysWakeCh: make(chan struct{}, 1), bindRun: bindRun{wake: make(chan struct{}, 1)},
		revs: map[revKey]*policyv1.Revocation{}, revUnsynced: map[revKey]struct{}{}, acmes: map[string]*hubv1.AcmeChallenge{}, acmeSeq: map[string]uint64{}, lastPub: map[string]string{}}
	a.started = cfg.Now()
	a.nftTable.g = cfg.NftGuard

	w := &fsx.Writer{Hook: cfg.FSHook}
	root, err := store.Open(cfg.Root, w)
	if err != nil {
		return nil, fmt.Errorf("agent: open the store: %w", err)
	}
	a.root = root
	a.fsw = w
	a.loadImageServed()
	a.markEstablishedNode()
	a.ncs = nodecfg.New(root.Path(store.DirConfig), w)
	// A certificate whose CN is no node id would leave self as sixteen zero bytes: the
	// node would not know itself in the PairTable and would probe its own address as a
	// peer. enroll refuses such a certificate at enrolment; this covers one that was
	// stored by another version or edited on disk.
	id, ok := enroll.ParseNodeID(cfg.Identity.NodeID())
	if !ok {
		return nil, errors.New("agent: the node certificate's subject is not a node id")
	}
	copy(a.self[:], id)
	a.loadServingConfig()
	a.loadRoleHold()
	a.loadBindOld()
	a.loadRevocations()
	if _, err := os.Stat(a.dnsOwedPath()); err == nil {
		// a restart of dns the last run owed and did not make (see dnsOwedPath)
		a.dnsRestart.Store(true)
		// dns may run on any older config: report none until the restart is made.
		a.servedVersion.Store(0)
	}

	a.facts = freefacts.New()
	a.free = telem.NewFreeCounters(cfg.Now, nil)
	a.act = telem.NewActivity(&recordLookup{a: a}, cfg.Now, nil)

	// The three connections: Control, transfers and uploads never share one.
	pool := func(r hubconn.Role) *hubconn.Pool {
		return hubconn.NewPool(func() (*grpc.ClientConn, error) { return cfg.Dial(r) })
	}
	a.ctlPool, a.xferPool, a.uplPool = pool(hubconn.RoleControl), pool(hubconn.RoleTransfer), pool(hubconn.RoleUpload)

	a.xfer = transfer.New(transfer.Config{Conn: a.xferPool, Root: cfg.TrustRoot, HubNow: a.hubNow, Idle: cfg.TransferIdle, Batch: cfg.FetchBatch})
	a.push = push.New(push.Config{Dir: root.Path(store.DirPush), W: w, Root: push.RootFunc(cfg.TrustRoot)})
	app, rep, err := apply.Open(apply.Config{
		Root: root, Fetcher: blobfetch.New(a.xfer), Tables: a.push, Snapshots: verifiedSnapshots{a: a},
		Head:    a.headForApply,
		Now:     a.steadyUnix, // for push.Writer.Load, whose now TableInUse is compared with
		Decoder: cfg.Version, BlobGrace: cfg.BlobGrace, RejudgeAfter: rejudgeDelay(cfg.RejudgeDelay),
	})
	if err != nil {
		return nil, fmt.Errorf("agent: open the applied state: %w", err)
	}
	a.app = app
	a.cat = a.newCatalogManager()
	// The details are fixed lines: the errors of the report may carry paths.
	if rep.Load.Corrupt != nil {
		// The node serves its old image until it has caught up, and policy changes are not
		// visible meanwhile: someone has to know why.
		a.al.Alert(alert.Alert{Code: alert.StateDamaged, Detail: "the applied state could not be read and was set aside"})
	}
	// A state.bin that is gone, or an older copy, loads as a new or a good state and has the
	// same effect: only the floor shows it. It is 0 on a new node.
	if app.Floor() > 0 && rep.Load.Corrupt == nil {
		a.al.Alert(alert.Alert{Code: alert.StateDamaged, Detail: "the applied state is missing or older than the served image; dns keeps that image until the node has caught up"})
	}
	// ServedTaken is the same older copy at the image's own seq, which sets no floor.
	if len(rep.Load.Lost) > 0 || rep.ServedTaken > 0 {
		detail := "the applied state was repaired at start"
		if rep.SaveErr != nil {
			detail = "the applied state was repaired at start and could not be saved"
		}
		a.al.Alert(alert.Alert{Code: alert.StateDamaged, Detail: detail})
	}
	if rep.Load.VerdictsCorrupt != nil {
		a.al.Alert(alert.Alert{Code: alert.StateDamaged, Detail: "the record of refused blobs could not be read"})
	}
	if rep.Push.Dropped != nil {
		a.al.Alert(alert.Alert{Code: alert.StateDamaged, Detail: "the stored push failed its check and was dropped"})
	}
	if rep.RejudgeErr != nil {
		a.al.Alert(alert.Alert{Code: alert.StateDamaged, Detail: "refused blobs could not be judged again at start"})
		a.judgeFailed = true
	}
	if rep.ImageErr != nil {
		a.al.Alert(alert.Alert{Code: alert.ImagePublishFailed, Detail: "the image of the applied state could not be built at start; dns keeps the current one"})
	}
	a.loadCutReports()
	a.refreshAppliedViews()

	key, _ := cfg.Identity.Key().PrivateKey.(*ecdsa.PrivateKey)
	a.zk = &zonekeys.Store{Root: root, Key: key, Zones: a.zones, Now: cfg.Now}
	a.loadZoneKeys()

	a.probe = probe.New(probe.Config{
		// Every live zone, never zones[0]: the list is sorted, not marked, so the first
		// one is the retired zone for half of all domain changes. A copy, because the
		// config's slice is shared with its readers.
		Zones: func() []string { return append([]string(nil), a.zones()...) },
		Roots: a.probeRoots,
		Now:   cfg.Now, Every: cfg.ProbeEvery, Timeout: cfg.ProbeTimeout, Dial: cfg.ProbeDial,
		DoTPort: cfg.ProbePorts[0], DoHPort: cfg.ProbePorts[1],
	})
	a.syncProbeTargets()

	a.ctl = control.New(control.Config{
		HubFn: a.ctlPool.Client, Redial: a.ctlPool.Reset, Heartbeat: a.heartbeat, Now: cfg.Now,
		HeartbeatEvery: cfg.HeartbeatEvery, ServerTimeTimeout: cfg.ServerTimeTimeout, Trace: cfg.ControlTrace,
		CB: control.Callbacks{
			ServerTime: a.onServerTime, HeadNotice: a.onHeadNotice, FreeDNSOff: a.onFreeOff, StreamState: a.onStream, RoleHold: a.onRoleHold,
			Push: a.onPush, Revocation: a.onRevocation, NodeConfig: a.onNodeConfig, CertBundle: a.onCertBundle, Acme: a.onAcme,
			DomainTest: a.onDomainTest,
		},
	})
	a.spool = a.openSpool()
	a.upl = upload.New(upload.Config{Conn: a.uplPool, Counters: a.free, Activity: a.act,
		CountersPoll: cfg.CountersPoll, ActivityEvery: cfg.ActivityEvery, Spool: a.spool})
	a.unb = newUnbound(cfg)
	a.startBundleParts()
	// The stored set is checked by hash and opened before anything is published to dns, and so before
	// the first image (p6-catalog 11.3, Start). It comes last because a refused file is reported to the
	// hub through the Control client.
	a.startCatalog()
	return a, nil
}

func rejudgeDelay(d time.Duration) time.Duration {
	switch {
	case d < 0:
		return 0
	case d == 0:
		return apply.DefaultRejudgeDelay
	}
	return d
}

// newUnbound is the supervisor of the two Unbound processes. The agent builds it, and
// so does the start before the agent exists (serve_pending.go): the two must judge
// and render alike, or the one that takes over would refuse the other's files.
func newUnbound(cfg Config) *unbound.Supervisor {
	return unbound.New(unbound.Config{Runner: cfg.Runner, Files: cfg.Files, Alert: cfg.Alert, ConfDir: UnboundConfDir,
		Identified: unboundParams(cfg, unbound.Identified), Free: unboundParams(cfg, unbound.Free),
		Binary: cfg.UnboundBinary, Control: cfg.UnboundControl, Gate: func() error { return coreGate(cfg) }, StartRetry: cfg.UnboundStartRetry})
}

func unboundParams(cfg Config, k unbound.Kind) unbound.Params {
	p := cfg.UnboundIdentified
	if k == unbound.Free {
		p = cfg.UnboundFree
	}
	if p.Kind == 0 {
		p = unbound.DefaultParams(k)
		if k == unbound.Free && cfg.Conf.FreeOutgoingInterface.IsValid() {
			p.OutgoingInterface = cfg.Conf.FreeOutgoingInterface
		}
	}
	return p
}

// loadServingConfig makes the NodeConfig of the start the one in memory.
func (a *Agent) loadServingConfig() {
	s, err := a.ncs.LoadServing(a.cfg.ConfPath)
	if err != nil {
		a.al.Alert(alert.Alert{Code: alert.ConfigFallback, Detail: "no NodeConfig and no bind address"})
		return
	}
	if s.Source != nodecfg.Current {
		a.al.Alert(alert.Alert{Code: alert.ConfigFallback, Detail: "serving from " + s.Source.String()})
	}
	if s.Config != nil {
		a.nodeCfg.Store(s.Config)
		a.cfgVersion.Store(s.Config.Version)
		a.lastApplied = s.Config.Version
		a.servedVersion.Store(s.Config.Version)
		if s.Source != nodecfg.PlainOnly {
			a.dnsKey = dnsKeyOf(s.Config)
		}
	}
}

// dnsKeyOf is what a NodeConfig fixes in the dns process: the address its
// listeners bind to.
func dnsKeyOf(c *hubv1.NodeConfig) string {
	if ip, ok := addrOf(c.DnsBindIp); ok {
		return ip.String()
	}
	return ""
}

// Run starts everything and returns when ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	srv, err := sock.Listen(sock.ServerConfig{Path: a.cfg.SockPath, Group: a.cfg.SockGroup, Check: a.cfg.PeerCheck,
		RunID: uint64(a.started.UnixNano()), H: a.sockHandlers()})
	if err != nil {
		return fmt.Errorf("agent: the agent socket: %w", err)
	}
	a.srv = srv
	go srv.Serve(ctx)
	a.cfg.DNS.bind(srv)
	a.publishAll()

	var wg sync.WaitGroup
	start := func(f func()) {
		wg.Add(1)
		go func() { defer wg.Done(); f() }()
	}
	start(func() { a.ctl.Run(ctx) })
	start(func() { a.upl.Run(ctx) })
	start(func() { a.probe.Run(ctx) })
	start(func() { a.logLoop(ctx) })
	start(func() { a.cutTellLoop(ctx) })
	start(func() { a.catalogLoop(ctx) })
	start(func() { a.tableLoop(ctx) })
	start(func() { a.sweepLoop(ctx) })
	start(func() { a.revSaveLoop(ctx) })
	start(func() { a.imageMarkLoop(ctx) })
	start(func() { a.systemLoop(ctx) })
	start(func() { a.renewLoop(ctx) })
	start(func() { a.hubWatchLoop(ctx) })
	if a.cfg.DNS != nil {
		a.cfg.DNS.Subscribe(a.onProxyState)
	}
	start(func() { a.bindLoop(ctx) })
	for _, p := range a.cfg.Parts {
		start(func() { a.runPart(ctx, p) })
	}
	<-ctx.Done()
	wg.Wait()
	if a.spool != nil {
		_ = a.spool.Close()
	}
	srv.Close()
	a.ctlPool.Close()
	a.xferPool.Close()
	a.uplPool.Close()
	return nil
}

// probeRoots is the CA pool the probe of one zone trusts. Three states of the probed
// zone are told apart, because the two zones of a window can differ in certificate
// mode on a healthy system (the hub decides the mode per zone: an uploaded or ACME
// wildcard that covers a zone gives it a public chain, every other zone gets a leaf of
// the zone CA; a domain change leaves the old zone public and the new zone private
// until the new order succeeds):
//
//   - the zone's own bundle holds a private-CA root: that pool;
//   - the zone's own bundle holds no self-signed root, a public chain: nil, the
//     system's public roots, whatever the other zones hold. Failing it closed would
//     make a peer that serves a valid public leaf read as down, and a node cut off
//     from the hub would be failed over while it serves;
//   - the zone has no bundle: the private-CA roots of the other live zones. One zone
//     CA covers both zones of a window, so a peer whose new leaf has arrived passes,
//     while an arbitrary publicly trusted certificate is still refused: the zone is
//     the start of a window in private-CA mode, and the system roots would let an
//     on-path party make a dead peer read as up. With no such root the node is in
//     public-CA mode: nil. Until the trust pass has reissued the old zone's bundle, the
//     lent root is the zone CA from before the window and permits only the old zone, so
//     a peer's new-zone leaf fails its name constraints for those seconds: that zone
//     fails closed and the round passes through the old zone (T345F-SEC-R5-3).
//
// A "private-CA root" is the hub's name-constrained zone CA (zonekeys.Cert.Roots), not any
// self-signed certificate in the chain: a public chain uploaded with its own root is public.
//
// Only the probed zone's bundle counts for the first two states, and the zone is the
// one being probed, not the first of the sorted list: at the start of a window the new
// zone may sort first and have no bundle yet, which would send the old zone's leaf to
// the wrong pool and fail every probe.
func (a *Agent) probeRoots(zone string) *x509.CertPool {
	live := a.zones()
	a.mu.Lock()
	var own, others []*zonekeys.Cert
	for _, c := range a.zoneKeys {
		switch {
		case zonekeys.Live(c.SANs, []string{zone}):
			own = append(own, c)
		case len(c.Roots) > 0 && zonekeys.Live(c.SANs, live):
			others = append(others, c)
		}
	}
	a.mu.Unlock()
	if len(own) > 0 {
		if pool := zonekeys.CARoots(own); len(pool.Subjects()) > 0 { //nolint:staticcheck // only the count is wanted
			return pool
		}
		return nil
	}
	if len(others) > 0 {
		return zonekeys.CARoots(others)
	}
	return nil
}
