package alert

import (
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	UnboundDown         = "unbound_down"
	UnboundRefused      = "unbound_refused"
	UnboundReloadFail   = "unbound_reload_fail"
	CorePattern         = "core_pattern"
	HostResolver        = "host_resolver"
	ConntrackLow        = "conntrack_low"
	SyncookiesOff       = "syncookies_off"
	NftFailed           = "nft_failed"
	SysctlOff           = "sysctl_off"
	ChronyFailed        = "chrony_failed"
	UpstreamLoop        = "upstream_loop"
	QuarantineTwoNodes  = "quarantine"
	PushRefused         = "push_refused"
	StateDamaged        = "state_damaged"
	ConfigFallback      = "config_fallback"
	FreeBindFailed      = "free_bind_failed"
	UnboundUnwanted     = "unbound_unwanted"
	UnboundUnsupervised = "unbound_unsupervised"
	UnboundStale        = "unbound_stale"
	CertBundleRefused   = "cert_bundle_refused"
	Skew                = "clock_skew"
	HubUnreachable      = "hub_unreachable"
	CertRenewFailed     = "cert_renew_failed"
	RevocationOverflow  = "revocation_overflow"
	DNSRestartFailed    = "dns_restart_failed"
	ImagePublishFailed  = "image_publish_failed"
	ChainMismatch       = "chain_mismatch"
	RevocationsNotSaved = "revocations_not_saved"
	SpoolFull           = "spool_full"
	SpoolBadFile        = "spool_bad_file"
	SpoolOff            = "spool_off"
	CatalogDisk         = "catalog_disk"
	CatalogFetch        = "catalog_fetch"
	CatalogRefused      = "catalog_refused"
	CatalogDNSRefused   = "catalog_dns_refused"
	RootZoneRefused     = "root_zone_refused"
	RootStaleIsolated   = "root_stale_isolated"
	RootRefused         = "root_refused"
	BundleFailed        = "bundle_failed"
)

type Alert struct {
	Code   string
	Detail string
}

type Alerter interface {
	Alert(a Alert)
}

type Clearer interface {
	Clear(code string)
}

func Clear(a Alerter, code string) {
	if c, ok := a.(Clearer); ok {
		c.Clear(code)
	}
}

type Trier interface {
	TryAlert(a Alert) bool
	TryClear(code string) bool
}

func Raise(a Alerter, x Alert) bool {
	if t, ok := a.(Trier); ok {
		return t.TryAlert(x)
	}
	a.Alert(x)
	return true
}

func TryClear(a Alerter, code string) bool {
	if t, ok := a.(Trier); ok {
		return t.TryClear(code)
	}
	Clear(a, code)
	return true
}

type Discard struct{}

func (Discard) Alert(Alert) {}

type Memory struct {
	mu      sync.Mutex
	counts  map[string]int
	last    map[string]string
	cleared map[string]int
}

func (m *Memory) Alert(a Alert) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.counts == nil {
		m.counts, m.last = map[string]int{}, map[string]string{}
	}
	m.counts[a.Code]++
	m.last[a.Code] = a.Detail
}

func (m *Memory) Clear(code string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cleared == nil {
		m.cleared = map[string]int{}
	}
	m.cleared[code]++
}

func (m *Memory) Cleared(code string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cleared[code]
}

func (m *Memory) Count(code string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.counts[code]
}

func (m *Memory) Last(code string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.last[code]
}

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

type Log struct {
	W   io.Writer
	Now func() time.Time

	mu   sync.Mutex
	last map[string]time.Time

	once    sync.Once
	q       chan string
	dropped atomic.Uint64
}

const logQueue = 256

func (l *Log) Alert(a Alert) { l.TryAlert(a) }

func (l *Log) TryAlert(a Alert) bool {
	return l.try(a.Code, fmt.Sprintf("ctrlz-agent alert code=%s detail=%q\n", a.Code, a.Detail))
}

func (l *Log) Clear(code string) { l.TryClear(code) }

func (l *Log) TryClear(code string) bool {
	return l.try("clear:"+code, fmt.Sprintf("ctrlz-agent alert_clear code=%s\n", code))
}

func (l *Log) try(key, line string) bool {
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	l.mu.Lock()
	defer l.mu.Unlock()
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

type Multi struct {
	members []Alerter

	mu sync.Mutex

	taken map[string]map[int]bool
}

func NewMulti(members ...Alerter) *Multi { return &Multi{members: members} }

func (m *Multi) Clear(code string) {
	for _, x := range m.members {
		Clear(x, code)
	}
}

func (m *Multi) Alert(a Alert) {
	for _, x := range m.members {
		x.Alert(a)
	}
}

func (m *Multi) TryAlert(a Alert) bool {
	return m.try("a:"+a.Code, "c:"+a.Code, func(x Alerter) bool { return Raise(x, a) })
}

func (m *Multi) TryClear(code string) bool {
	return m.try("c:"+code, "a:"+code, func(x Alerter) bool { return TryClear(x, code) })
}

func (m *Multi) try(key, other string, offer func(Alerter) bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.taken, other)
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
