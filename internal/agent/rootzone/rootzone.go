// Package rootzone is the node's local root zone (p6-ops 8.3, T-026, R32): it proves a zone
// that came in a `dnsroot` bundle, writes it in canonical form where both Unbound processes read
// it, runs the state machine of fresh, stale_online and stale_isolated, and answers the
// Heartbeat with where it stands.
//
// What it trusts, and what it does not. The panel's `catalog` key signs the bundle, but a
// stolen catalog key must not be able to hand a node a false root (finding 5 of the spec), and
// the NS and glue records of the root are not signed by anyone. So the agent proves the zone
// itself, with the trust anchor of `dns-root-data` (offline-signed `node` and `unbound`
// bundles): ZONEMD over the whole zone, and the apex signatures that bind that digest. The bytes
// Unbound reads are the agent's own rendering of the parsed records, never the received file.
//
// The package takes the Unbound supervisor and the fault set through two small interfaces, so
// it imports neither the agent nor the supervisor's internals, and tests give it fakes.
package rootzone

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	rz "github.com/Kup1ng/CtrlZ-Shared/rootzone"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
)

// Production paths: the zone goes next to the two configurations, and the anchor and the hints
// are the files of `dns-root-data`.
const (
	DefaultDir     = "/etc/ctrlz/unbound"
	ZoneFile       = "root.zone"
	DefaultAnchors = "/usr/share/dns/root.key"
	DefaultHints   = "/usr/share/dns/root.hints"
)

// LiveEvery is how often the live-root test runs while the node is in a stale state (D31).
const LiveEvery = 10 * time.Minute

// liveProbes is how many root addresses one live test asks, and liveTimeout how long each gets.
const (
	liveProbes  = 5
	liveTimeout = 3 * time.Second
	// maxHints bounds the root hints read (a real file holds 26 addresses).
	maxHints = 64
	// maxLive bounds the history of live results kept.
	maxLive = 16
)

// Applier changes both Unbound processes to a shape, or neither (unbound.Supervisor).
type Applier interface {
	ApplyRoot(ctx context.Context, mode unbound.RootMode, serial uint32) error
}

// Faults is the node's fault set (agent.Faults).
type Faults interface {
	Set(fault hubv1.NodeFault, on bool)
}

// Querier sends one DNS message to addr over network ("udp" or "tcp") and returns the answer's
// wire form. A test replaces it; the default dials from a fresh socket on every call.
type Querier func(ctx context.Context, network, addr string, wire []byte) ([]byte, error)

// Config is what a Manager needs.
type Config struct {
	// Dir holds root.zone. Anchors and Hints are the files of dns-root-data.
	Dir, Anchors, Hints string
	Apply               Applier
	Faults              Faults
	Alert               alert.Alerter
	// Now is the hub-corrected clock: the live test and the dates of the zone are judged by the
	// real date, not by the node's own.
	Now func() time.Time
	// Query and Pick are for tests: the transport of the live test and the choice of an address.
	Query Querier
	Pick  func(n int) int
	// Every replaces LiveEvery.
	Every time.Duration
}

// Manager is the local root zone of one node. It is an agent Part.
type Manager struct {
	cfg Config

	// op orders Offer and the periodic pass: one change of the zone at a time.
	op sync.Mutex

	mu      sync.Mutex // guards the fields below, which Heartbeat reads
	have    bool
	serial  uint32
	expires time.Time
	state   rz.State
	applied unbound.RootMode
	live    []bool
}

// New returns a Manager. Load must run before the Unbound units start.
func New(cfg Config) *Manager {
	if cfg.Dir == "" {
		cfg.Dir = DefaultDir
	}
	if cfg.Anchors == "" {
		cfg.Anchors = DefaultAnchors
	}
	if cfg.Hints == "" {
		cfg.Hints = DefaultHints
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Alert == nil {
		cfg.Alert = alert.Discard{}
	}
	if cfg.Every == 0 {
		cfg.Every = LiveEvery
	}
	if cfg.Query == nil {
		cfg.Query = dialQuery
	}
	if cfg.Pick == nil {
		cfg.Pick = randIndex
	}
	return &Manager{cfg: cfg, state: rz.StateNone}
}

func (m *Manager) path() string { return filepath.Join(m.cfg.Dir, ZoneFile) }

func (m *Manager) fault(f hubv1.NodeFault, on bool) {
	if m.cfg.Faults != nil {
		m.cfg.Faults.Set(f, on)
	}
}

// Load reads the zone a previous run left and returns the shape the Unbound units should start
// with. It proves the zone again (no date rule, an equal serial passes): the file is the agent's
// own, but nothing here assumes the disk is what was written. It applies nothing, so a restart of
// the agent does not flap the processes. A zone that is already near its end starts as `none`
// shape: the live test decides at the first pass, before anything is switched on.
func (m *Manager) Load() unbound.RootMode {
	m.op.Lock()
	defer m.op.Unlock()
	b, err := readCapped(m.path(), rz.MaxBytes)
	if err != nil {
		return unbound.RootOff
	}
	res, err := m.check(b, false, 0)
	if err != nil {
		// The file stays where it is (it is what the next good one will replace), but nothing
		// reads it: no block is rendered for it.
		m.cfg.Alert.Alert(alert.Alert{Code: alert.RootZoneRefused, Detail: "the stored root zone does not prove itself"})
		m.fault(hubv1.NodeFault_NODE_FAULT_ROOT_ZONE_REFUSED, true)
		return unbound.RootOff
	}
	now := m.cfg.Now()
	m.mu.Lock()
	m.have, m.serial, m.expires = true, res.Serial, res.Expires
	fresh := res.Expires.Sub(now) > rz.FreshMargin
	if fresh {
		m.state, m.applied = rz.StateFresh, unbound.RootFresh
	} else {
		// Stale: not decided until a live test has run.
		m.state, m.applied = rz.StateNone, unbound.RootOff
	}
	m.mu.Unlock()
	if fresh {
		return unbound.RootFresh
	}
	return unbound.RootOff
}

// check proves zone bytes against the anchors of dns-root-data. A node never applies the date
// rule (an old zone is the point of a cut); haveSerial says whether to hold the zone to the
// installed serial, which an equal serial meets.
func (m *Manager) check(zone []byte, haveSerial bool, serial uint32) (*rz.Result, error) {
	ab, err := readCapped(m.cfg.Anchors, 64<<10)
	if err != nil {
		return nil, fmt.Errorf("rootzone: the trust anchor does not read: %w", err)
	}
	anchors, err := rz.ParseAnchors(ab)
	if err != nil {
		return nil, err
	}
	return rz.Check(zone, rz.Options{Anchors: anchors, Now: m.cfg.Now(), HaveSerial: haveSerial, Serial: serial, EqualOK: true})
}

// ErrRefused wraps every refusal of a zone, so a caller can tell it from a failure of the host.
var ErrRefused = errors.New("rootzone: the zone was refused")

// Offer takes the zone file of a downloaded `dnsroot` bundle (p6-ops 8.3). In every state it runs
// the same proof as the panel, with the anchor of dns-root-data, no date rule and a serial equal
// to or above the installed one, writes the zone again from the parsed records, and lets the state
// machine apply it. A refused zone leaves the last one in use and raises `root_zone_refused`.
func (m *Manager) Offer(ctx context.Context, zonePath string) error {
	m.op.Lock()
	defer m.op.Unlock()
	b, err := readCapped(zonePath, rz.MaxBytes)
	if err != nil {
		return m.refused(fmt.Errorf("%w: the file does not read", ErrRefused))
	}
	m.mu.Lock()
	have, serial := m.have, m.serial
	m.mu.Unlock()
	res, err := m.check(b, have, serial)
	if err != nil {
		var e *rz.Error
		if errors.As(err, &e) {
			return m.refused(fmt.Errorf("%w: %s", ErrRefused, e.Code))
		}
		return m.refused(err)
	}
	old, oldErr := os.ReadFile(m.path())
	if err := writeAtomic(m.path(), res.Canonical, 0o640); err != nil {
		return m.refused(fmt.Errorf("rootzone: the zone cannot be written: %w", err))
	}
	cand := info{have: true, serial: res.Serial, expires: res.Expires}
	if err := m.settle(ctx, cand, true); err != nil {
		// ApplyRoot's own rollback reloaded the processes while the new file was still on disk, so
		// they may hold the new zone (or none). The previous file goes back first, and then both
		// processes are put on the shape and serial that were committed, so what they hold is what
		// the state says. Best effort: a second failure leaves the fault raised and the next pass
		// retries nothing it can see, which is why this runs on a context an interrupt cannot end.
		if oldErr == nil {
			_ = writeAtomic(m.path(), old, 0o640)
		} else {
			_ = os.Remove(m.path())
		}
		m.mu.Lock()
		mode, prevSerial := m.applied, m.serial
		m.mu.Unlock()
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		_ = m.cfg.Apply.ApplyRoot(rctx, mode, prevSerial)
		cancel()
		return m.refused(err)
	}
	m.fault(hubv1.NodeFault_NODE_FAULT_ROOT_ZONE_REFUSED, false)
	alert.Clear(m.cfg.Alert, alert.RootZoneRefused)
	return nil
}

func (m *Manager) refused(err error) error {
	m.cfg.Alert.Alert(alert.Alert{Code: alert.RootZoneRefused, Detail: "a root zone was not taken; the last one stays in use"})
	m.fault(hubv1.NodeFault_NODE_FAULT_ROOT_ZONE_REFUSED, true)
	return err
}

type info struct {
	have    bool
	serial  uint32
	expires time.Time
}

// settle decides the state for a zone and applies its shape. force applies even when the shape is
// the one in use (a new serial needs the processes to read the new file). On an error nothing is
// committed: the state, the serial and the shape stay as they were.
func (m *Manager) settle(ctx context.Context, c info, force bool) error {
	m.mu.Lock()
	cur, applied := m.state, m.applied
	live := append([]bool(nil), m.live...)
	m.mu.Unlock()

	now := m.cfg.Now()
	in := rz.StateInput{Have: c.have, Expires: c.expires, Now: now, Current: cur, Live: live}
	st, needLive := rz.Decide(in)
	if !needLive && c.have && c.expires.Sub(now) <= rz.FreshMargin && (cur == rz.StateStaleOnline || cur == rz.StateStaleIsolated) {
		// Stale and already decided once: each pass adds a result, three equal ones move it.
		needLive = true
	}
	if needLive {
		live = append(live, m.liveTest(ctx))
		if len(live) > maxLive {
			live = live[len(live)-maxLive:]
		}
		in.Live = live
		st, _ = rz.Decide(in)
	}
	if st == rz.StateFresh || st == rz.StateNone {
		live = nil
	}
	mode := modeOf(st)
	if mode != applied || force && mode != unbound.RootOff {
		if err := m.cfg.Apply.ApplyRoot(ctx, mode, c.serial); err != nil {
			// The live result is still worth keeping: three results in a row are what move the state.
			m.mu.Lock()
			m.live = live
			m.mu.Unlock()
			return fmt.Errorf("rootzone: the processes did not take the zone: %w", err)
		}
	}
	m.mu.Lock()
	m.have, m.serial, m.expires = c.have, c.serial, c.expires
	m.state, m.applied, m.live = st, mode, live
	m.mu.Unlock()
	m.fault(hubv1.NodeFault_NODE_FAULT_ROOT_STALE_ISOLATED, st == rz.StateStaleIsolated)
	if st == rz.StateStaleIsolated && cur != st {
		m.cfg.Alert.Alert(alert.Alert{Code: alert.RootStaleIsolated, Detail: "no live root answers; the node runs on the local root zone with its signature dates ignored"})
	}
	return nil
}

func modeOf(s rz.State) unbound.RootMode {
	switch s {
	case rz.StateFresh:
		return unbound.RootFresh
	case rz.StateStaleIsolated:
		return unbound.RootIsolated
	}
	return unbound.RootOff
}

// Run is the periodic pass: at the start and every Every it lets the state machine look again, so
// a zone that ages into the stale states is noticed with no new bundle, and the live test runs
// every 10 minutes in the stale states.
func (m *Manager) Run(ctx context.Context) {
	m.pass(ctx)
	t := time.NewTicker(m.cfg.Every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.pass(ctx)
		}
	}
}

func (m *Manager) pass(ctx context.Context) {
	m.op.Lock()
	defer m.op.Unlock()
	m.mu.Lock()
	c := info{have: m.have, serial: m.serial, expires: m.expires}
	m.mu.Unlock()
	if !c.have {
		return
	}
	if err := m.settle(ctx, c, false); err != nil {
		m.fault(hubv1.NodeFault_NODE_FAULT_ROOT_ZONE_REFUSED, true)
		m.cfg.Alert.Alert(alert.Alert{Code: alert.RootZoneRefused, Detail: "the processes did not take the root zone state"})
		return
	}
	// A pass that applied cleanly ends a refusal of the apply, but not the refusal of a bundle:
	// that one is ended by the next good Offer.
}

// Config is part of the agent's Part interface; the root zone takes nothing from a NodeConfig.
func (m *Manager) Config(*hubv1.NodeConfig) {}

// Heartbeat fills RootZoneReport (7.4).
func (m *Manager) Heartbeat(hb *hubv1.Heartbeat) { hb.RootZone = m.Report() }

// Report is where the local root zone stands. It takes no lock that Offer holds across work.
func (m *Manager) Report() *hubv1.RootZoneReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := &hubv1.RootZoneReport{State: hubv1.RootZoneState_ROOT_ZONE_STATE_NONE}
	if !m.have {
		return r
	}
	switch m.state {
	case rz.StateFresh:
		r.State = hubv1.RootZoneState_ROOT_ZONE_STATE_FRESH
	case rz.StateStaleOnline:
		r.State = hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ONLINE
	case rz.StateStaleIsolated:
		r.State = hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ISOLATED
	}
	r.Serial, r.ExpiresAt = m.serial, m.expires.Unix()
	return r
}

// ---- the live-root test

// liveTest is the agent's own test that live roots answer (8.3): `. DNSKEY` with DO, a fresh id and
// a fresh source port each time, to five random addresses of the root hints (UDP, then TCP when
// the answer is cut), 3 s each. It passes when one answer's RRSIG verifies in Go to the trust
// anchor with the real date. It touches neither Unbound nor a cache, so an answer cached
// anywhere cannot make it pass, and a replayed old answer fails it (its signatures are over).
func (m *Manager) liveTest(ctx context.Context) bool {
	ab, err := readCapped(m.cfg.Anchors, 64<<10)
	if err != nil {
		return false
	}
	anchors, err := rz.ParseAnchors(ab)
	if err != nil {
		return false
	}
	addrs := m.hintAddrs()
	// Five asks count. An address this host has no route to (an IPv6 address on a v4-only host)
	// says nothing about the roots, so it is drawn again instead of counting as a failure,
	// within a bound.
	asked := 0
	for draws := 0; asked < liveProbes && len(addrs) > 0 && draws < 4*liveProbes; draws++ {
		i := m.cfg.Pick(len(addrs))
		a := addrs[i]
		addrs = append(addrs[:i], addrs[i+1:]...)
		ok, local := m.askRoot(ctx, a, anchors)
		if ok {
			return true
		}
		if !local {
			asked++
		}
	}
	return false
}

// askRoot reports whether the root at a answered with a proven DNSKEY set, and whether a failure
// was this host's own (no route), which does not count as an ask.
func (m *Manager) askRoot(ctx context.Context, a netip.Addr, anchors []rz.Anchor) (ok, local bool) {
	id, err := randID()
	if err != nil {
		return false, false
	}
	q := new(dns.Msg)
	q.SetQuestion(".", dns.TypeDNSKEY)
	q.SetEdns0(4096, true)
	q.Id = id
	q.RecursionDesired = false
	wire, err := q.Pack()
	if err != nil {
		return false, false
	}
	addr := net.JoinHostPort(a.String(), "53")
	for _, network := range []string{"udp", "tcp"} {
		cctx, cancel := context.WithTimeout(ctx, liveTimeout)
		ans, err := m.cfg.Query(cctx, network, addr, wire)
		cancel()
		if err != nil {
			return false, isLocalUnreachable(err)
		}
		var r dns.Msg
		if r.Unpack(ans) != nil || r.Id != id {
			return false, false // not the answer to this ask: a blind injector does not know the id
		}
		if r.Truncated && network == "udp" {
			continue
		}
		return rz.CheckDNSKEYAnswer(ans, anchors, m.cfg.Now()) == nil, false
	}
	return false, false
}

func isLocalUnreachable(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EADDRNOTAVAIL)
}

// hintAddrs reads the addresses of the root hints file.
func (m *Manager) hintAddrs() []netip.Addr {
	b, err := readCapped(m.cfg.Hints, 256<<10)
	if err != nil {
		return nil
	}
	zp := dns.NewZoneParser(bytes.NewReader(b), ".", "")
	zp.SetIncludeAllowed(false)
	var out []netip.Addr
	for r, ok := zp.Next(); ok && len(out) < maxHints; r, ok = zp.Next() {
		switch v := r.(type) {
		case *dns.A:
			if a, ok := netip.AddrFromSlice(v.A); ok {
				out = append(out, a.Unmap())
			}
		case *dns.AAAA:
			if a, ok := netip.AddrFromSlice(v.AAAA); ok {
				out = append(out, a)
			}
		}
	}
	return out
}

// dialQuery is the real transport: a new socket for each ask, so the source port is the
// operating system's random one and no answer can be matched to an earlier ask.
func dialQuery(ctx context.Context, network, addr string, wire []byte) ([]byte, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if network == "tcp" {
		if len(wire) > 0xffff {
			return nil, errors.New("rootzone: message too long")
		}
		wire = append([]byte{byte(len(wire) >> 8), byte(len(wire))}, wire...)
	}
	if _, err := c.Write(wire); err != nil {
		return nil, err
	}
	if network == "tcp" {
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return nil, err
		}
		buf := make([]byte, int(l[0])<<8|int(l[1]))
		_, err := io.ReadFull(c, buf)
		return buf, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	return buf[:n], err
}

func randID() (uint16, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1<<16))
	if err != nil {
		return 0, err
	}
	return uint16(n.Int64()), nil
}

func randIndex(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// ---- files

// readCapped reads a regular file of at most max bytes; a longer one is an error, not a cut read.
func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("rootzone: not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("rootzone: the file is over its cap")
	}
	return b, nil
}

// writeAtomic writes through a temporary file in the same directory and a rename, so Unbound
// reads either the old zone or the new one and never half of one.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".root.zone-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}
