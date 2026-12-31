// Package alert is where the agent says that something on the node needs the
// owner. The proto has no alert message in P4 (the hub raises its alerts from
// Heartbeats and QuarantineReports), so an alert is a line in the agent's
// journal and a counter that the Heartbeat and a later hub intake can read.
//
// An alert has a code from a fixed list and a detail that is chosen by the
// caller from words it wrote itself: never a query name, an address, a
// resolver ID or an error string taken from a command. That keeps the no-trace
// rule of SC 5.2a true for everything the agent says.
package alert

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Codes. Each is a condition of the node, not an event.
const (
	UnboundDown         = "unbound_down"          // an Unbound unit is not running and was restarted
	UnboundRefused      = "unbound_refused"       // an Unbound was not started (version floor, a pinned setting, ranges), or one restarted past the agent does not pass the version check and keeps answering
	UnboundReloadFail   = "unbound_reload_fail"   // reload_keep_cache failed
	CorePattern         = "core_pattern"          // kernel.core_pattern can leave a core of a node process
	HostResolver        = "host_resolver"         // the host's resolver names a node's DNS_IP (T-561)
	ConntrackLow        = "conntrack_low"         // nf_conntrack_max below the measured value
	SyncookiesOff       = "syncookies_off"        // net.ipv4.tcp_syncookies is 0 or unreadable: a SYN flood fills the half-open queue (T-017)
	NftFailed           = "nft_failed"            // the nftables table could not be applied
	SysctlOff           = "sysctl_off"            // a kernel setting of the proxy role (p4b-proxy 5.5) is not the installed one
	ChronyFailed        = "chrony_failed"         // chrony's file or unit could not be updated
	UpstreamLoop        = "upstream_loop"         // an upstream of the NodeConfig is a node's own address (SC 5.2a, Loops)
	QuarantineTwoNodes  = "quarantine"            // an entry was refused and reported
	PushRefused         = "push_refused"          // a pushed table was refused
	StateDamaged        = "state_damaged"         // something on disk was lost, damaged or had to be repaired at start
	ConfigFallback      = "config_fallback"       // the node serves from a previous or no NodeConfig
	FreeBindFailed      = "free_bind_failed"      // dns could not open the FREE_IP listeners; DNS_IP keeps serving (SC 5.2b)
	UnboundUnwanted     = "unbound_unwanted"      // the unwanted.replies counter of the identified Unbound rose
	UnboundUnsupervised = "unbound_unsupervised"  // an Unbound unit is running that the agent refused to take over: it is not supervised
	UnboundStale        = "unbound_stale"         // an Unbound ran from a binary or library that was replaced; it was restarted
	CertBundleRefused   = "cert_bundle_refused"   // a CertBundle did not open or did not match
	Skew                = "clock_skew"            // the node clock differs from the hub's by more than 2 s
	HubUnreachable      = "hub_unreachable"       // no Control stream or no ServerTime for PanelStaleAfter (cleared when both are back)
	CertRenewFailed     = "cert_renew_failed"     // the node certificate could not be renewed; its own code so hub_unreachable and its clear mean only the loss of Control (CA-r1-4)
	RevocationOverflow  = "revocation_overflow"   // more revocation ids than the node holds: the oldest were dropped
	DNSRestartFailed    = "dns_restart_failed"    // ctrlz-dns could not be restarted onto a new NodeConfig
	ImagePublishFailed  = "image_publish_failed"  // the image of an applied state could not be published (disk fault)
	ChainMismatch       = "chain_mismatch"        // the entries the hub serves do not reach its signed head
	RevocationsNotSaved = "revocations_not_saved" // the revocation file could not be written: a restart now starts with none
	SpoolFull           = "spool_full"            // the analytics spool is over its cap: the oldest files were deleted (p5-analytics 4.5)
	SpoolBadFile        = "spool_bad_file"        // dns wrote a spool file that the agent refused and moved to bad/ (p5-analytics 4.5)
	SpoolOff            = "spool_off"             // the analytics spool could not be opened: analytics files are not sent until the next start (p5-analytics 4.5)
	SpoolStuck          = "spool_stuck"           // a directory in the spool that the agent cannot remove: only root can (p5-analytics 4.5)
	StateDiskShort      = "state_disk_short"      // the state disk is short of room and the listed spool does not account for it: ctrlz-dns is restarted to free files it may hold deleted (p5-analytics 4.7)
	HostFilterUnread    = "host_filter_unread"    // the host's ruleset could not be read for several rounds: the fault host_filter stands for it (p6-ops 7.5)
	HostFilterFound     = "host_filter_found"     // a packet filter of the host reaches the node; the line names the table and chain (p6-ops 7.5)
	RunShort            = "run_short"             // /run is short of room: ctrlz-dns, which can write there, is restarted (p5-analytics 4.7)
	SpoolOverrun        = "spool_overrun"         // ctrlz-dns makes spool files as fast as the agent removes them: it is restarted (p5-analytics 4.7)
	CatalogDisk         = "catalog_disk"          // less than 2 GiB free: the catalogue is not fetched (p6-catalog 11.3)
	CatalogFetch        = "catalog_fetch"         // a catalogue table could not be fetched or its reference written
	CatalogRefused      = "catalog_refused"       // the agent set a catalogue set aside: bytes that hash right and do not open
	CatalogDNSRefused   = "catalog_dns_refused"   // dns did not take a set the agent served; its own code, so a later ack of the old set does not end the agent's
	RootZoneRefused     = "root_zone_refused"     // a dnsroot zone did not prove itself, or the processes did not take it: the last one stays (p6-ops 8.3)
	RootStaleIsolated   = "root_stale_isolated"   // the local root zone runs with its signature dates ignored, since no live root answers (p6-ops 8.3)
	RootRefused         = "root_refused"          // an envelope of NodeConfig.root_chain was refused (p6-ops 4.2)
	BundleFailed        = "bundle_failed"         // a signed bundle the hub wants could not be fetched or did not verify (p6-ops 7.2)
	EndpointCut         = "endpoint_cut"          // the DNS of Endpoints whose policy cannot be read is cut (p4-nodes 7.6a); cleared when none is

	// The three below have codes of their own: Log writes one line a minute for a code, so a
	// line about one of them must not be what drops the line about a refused arrival.
	CertBundleDates      = "cert_bundle_dates"      // a zone CertBundle arrived outside its dates by the node clock
	CertBundleUnreadable = "cert_bundle_unreadable" // a stored zone certificate did not load at start
	CertBundleUnstored   = "cert_bundle_unstored"   // a good zone CertBundle could not be written; it is tried again
	CertBundlesDropped   = "cert_bundles_dropped"   // CertBundles arrived faster than the agent took them; the oldest were dropped
	XrayUploadStalled    = "xray_upload_stalled"    // uploads that stand, unread or unacknowledged, were ended or could not be (p4b-proxy 5.5)
)

// Alert is one condition.
type Alert struct {
	Code   string
	Detail string
	// Subject tells two things of one code apart, so that the line of the first does not
	// swallow the line of the second (Log). It is a fixed name from the caller's own list,
	// as the two Unbounds have, never an account, a zone or an address: Log keeps one
	// entry for each value for as long as it lives.
	Subject string
}

// key is what the bound of one line a minute counts by.
func (a Alert) key() string {
	if a.Subject == "" {
		return a.Code
	}
	return a.Code + "/" + a.Subject
}

// Alerter receives alerts. Alert must not block and must be safe to call from
// any goroutine.
type Alerter interface {
	Alert(a Alert)
}

// Clearer is an Alerter that also hears that a condition is over. It is a separate
// interface so an Alerter that only counts need not know it. The proto has no clear
// either, so a clear is a journal line, the other half of the alert line of the same
// code.
type Clearer interface {
	Clear(code string)
}

// Clear tells a that the condition of code is over, if a listens for it.
func Clear(a Alerter, code string) {
	if c, ok := a.(Clearer); ok {
		c.Clear(code)
	}
}

// Trier is an Alerter that can say whether a line was written. Log holds a code to one
// line a minute, and Alert gives the caller no answer, so a caller that keeps state
// about a raised alert (hub_unreachable) would believe a line that was dropped.
type Trier interface {
	TryAlert(a Alert) bool
	TryClear(code string) bool
}

// Raise sends x to a and reports whether it was written. An Alerter that keeps no
// such bound (Memory, Discard) always counts as written.
func Raise(a Alerter, x Alert) bool {
	if t, ok := a.(Trier); ok {
		return t.TryAlert(x)
	}
	a.Alert(x)
	return true
}

// TryClear tells a that the condition of code is over and reports whether a line was
// written. An Alerter that does not listen counts as written, so a caller never waits
// on something that cannot answer.
func TryClear(a Alerter, code string) bool {
	if t, ok := a.(Trier); ok {
		return t.TryClear(code)
	}
	Clear(a, code)
	return true
}

// Discard drops every alert.
type Discard struct{}

// Alert implements Alerter.
func (Discard) Alert(Alert) {}

// Memory keeps a count per code, for tests and for the Heartbeat.
type Memory struct {
	mu      sync.Mutex
	counts  map[string]int
	last    map[string]string
	cleared map[string]int
}

// Alert implements Alerter.
func (m *Memory) Alert(a Alert) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.counts == nil {
		m.counts, m.last = map[string]int{}, map[string]string{}
	}
	m.counts[a.Code]++
	m.last[a.Code] = a.Detail
}

// Clear implements Clearer.
func (m *Memory) Clear(code string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cleared == nil {
		m.cleared = map[string]int{}
	}
	m.cleared[code]++
}

// Cleared is how many times the condition of code was reported over.
func (m *Memory) Cleared(code string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cleared[code]
}

// Count is how many times code was raised.
func (m *Memory) Count(code string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.counts[code]
}

// Last is the detail of the last alert of code.
func (m *Memory) Last(code string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.last[code]
}

// Codes lists the codes raised so far, sorted.
func (m *Memory) Codes() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.counts))
	for c := range m.counts {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// Log writes an alert as one line, at most once a minute for one code and Subject, so a
// condition that is checked every minute is one line an hour, not sixty.
//
// The write is not made on the caller's goroutine. Alert is called from the Control
// receive loop (a clock skew) and other places that must never wait (L11), and W is
// the journal's pipe, which stops draining when journald stalls. Lines go through a
// bounded queue to one writer goroutine and are dropped when it is full; they are
// only diagnostics, and the Heartbeat does not depend on them.
type Log struct {
	W   io.Writer
	Now func() time.Time

	mu   sync.Mutex
	last map[string]time.Time
	// open holds the codes that have an alert line with no clear line after it. Many
	// callers say a condition is over at every success without keeping whether they
	// raised it, so the one place that knows what the journal holds decides. It is per
	// process: an alert of an earlier run is not cleared by this one.
	open map[string]bool

	once    sync.Once
	q       chan string
	dropped atomic.Uint64
}

// logQueue is how many lines wait for a slow writer.
const logQueue = 256

// Alert implements Alerter.
func (l *Log) Alert(a Alert) { l.TryAlert(a) }

// TryAlert implements Trier: false when the minute of the code has not ended or the
// queue was full, so the caller can ask again at its next look.
func (l *Log) TryAlert(a Alert) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := a.key()
	ok := l.try(key, fmt.Sprintf("ctrlz-agent alert code=%s detail=%q\n", a.Code, a.Detail))
	// Refused by the bound, the journal has a line of this key from within the minute,
	// which a clear may end. Dropped by a full queue with none before it, it has not.
	if _, said := l.last[key]; said {
		if l.open == nil {
			l.open = map[string]bool{}
		}
		l.open[a.Code] = true
	}
	return ok
}

// Clear implements Clearer: one fixed line, held to the same one a minute for a code
// as an alert is, under a key of its own so a clear never hides the next alert.
func (l *Log) Clear(code string) { l.TryClear(code) }

// TryClear implements Trier. A code with no alert line to end has nothing to write,
// and reports true: the caller owes no line.
func (l *Log) TryClear(code string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.open[code] {
		return true
	}
	if !l.try("clear:"+code, fmt.Sprintf("ctrlz-agent alert_clear code=%s\n", code)) {
		return false
	}
	delete(l.open, code)
	return true
}

// try queues line unless key wrote one in the last minute. The minute starts only when
// the line is queued: a line dropped because the queue was full must not hold the key
// back for a minute, or the caller's next look (which is the retry the Trier contract
// promises) would be refused for a line that was never written. write does not block,
// so holding mu across it costs nothing and keeps two callers from both passing.
// The caller holds mu.
func (l *Log) try(key, line string) bool {
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	if l.last == nil {
		l.last = map[string]time.Time{}
	}
	t := now()
	if p, ok := l.last[key]; ok && t.Sub(p) < time.Minute {
		return false
	}
	if !l.write(line) {
		return false
	}
	l.last[key] = t
	return true
}

func (l *Log) write(line string) bool {
	l.once.Do(func() {
		l.q = make(chan string, logQueue)
		go func() {
			for line := range l.q {
				_, _ = io.WriteString(l.W, line)
			}
		}()
	})
	select {
	case l.q <- line:
		return true
	default:
		l.dropped.Add(1)
		return false
	}
}

// Multi sends an alert to every Alerter. Build one with NewMulti: it keeps a retry
// memory, so it must not be copied.
type Multi struct {
	members []Alerter

	mu sync.Mutex
	// taken remembers, for the pending try of one alert or clear ("a:code",
	// "c:code"), which members already took the line. A caller that is told false asks
	// again with the same alert (checkHub every 5 s); without this memory every member
	// that did not refuse would hear it again each time, so a counter beside a journal
	// that holds the line back counts one edge a dozen times (CA-r3-1).
	taken map[string]map[int]bool
}

// NewMulti returns a Multi of members.
func NewMulti(members ...Alerter) *Multi { return &Multi{members: members} }

// Clear implements Clearer for the members that listen.
func (m *Multi) Clear(code string) {
	for _, x := range m.members {
		Clear(x, code)
	}
}

// Alert implements Alerter.
func (m *Multi) Alert(a Alert) {
	for _, x := range m.members {
		x.Alert(a)
	}
}

// TryAlert implements Trier: every member hears the alert once per attempt, and the
// answer is false while any member that can refuse (a Trier) refused. A member that
// cannot refuse, a counter, is neutral: it must not make the caller believe the
// journal has a line it held back (CA-r1-1). With no Trier among the members the
// answer is true. A retry after false is told only to the members that have not yet
// taken the line.
func (m *Multi) TryAlert(a Alert) bool {
	return m.try("a:"+a.key(), "c:"+a.Code, func(x Alerter) bool { return Raise(x, a) })
}

// TryClear implements Trier, as TryAlert does.
func (m *Multi) TryClear(code string) bool {
	return m.try("c:"+code, "a:"+code, func(x Alerter) bool { return TryClear(x, code) })
}

// try offers one line to the members that have not taken it, remembering who did
// until every Trier has. The opposite kind's memory is dropped: a clear after a
// pending alert (or the other way) is a new edge, and that edge starts afresh.
func (m *Multi) try(key, other string, offer func(Alerter) bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.taken {
		if k == other || strings.HasPrefix(k, other+"/") {
			delete(m.taken, k)
		}
	}
	done := m.taken[key]
	if done == nil {
		done = map[int]bool{}
	}
	ok := true
	for i, x := range m.members {
		if done[i] {
			continue
		}
		if offer(x) {
			done[i] = true
		} else {
			ok = false
		}
	}
	if ok {
		delete(m.taken, key)
		return true
	}
	if m.taken == nil {
		m.taken = map[string]map[int]bool{}
	}
	m.taken[key] = done
	return false
}
