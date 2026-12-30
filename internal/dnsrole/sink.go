package dnsrole

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// Sink is what the query path reports to the agent: free-path counts, activity
// and the messages an outside party can cause. Everything is best effort. A
// report that cannot be sent now (the socket is down, a buffer is full) is
// dropped and counted, never held without bound and never blocking a query.
// None of it holds a query name or, for the free counts, an address.
type Sink struct {
	send func(*sock.Msg) bool

	mu       sync.Mutex
	free     map[freeKey]uint64
	activity []sock.ActivityItem
	stats    func() sock.Stats
	urgent   func() bool
	dropped  uint64
	// actDropped is the part of dropped that was activity, which the agent must hear of as a loss.
	actDropped uint64
	// freeBind is the state of the FREE_IP listeners: freeBindSeen once the role has
	// reported it at all, freeBindFailed while the bind fails (SC 5.2b). It rides on the
	// stats message, which is the one way dns has to tell the agent a condition.
	freeBindSeen, freeBindFailed bool
}

type freeKey struct {
	proto   commonv1.Protocol
	outcome telemetryv1.FreeOutcome
	rcode   uint32
}

// maxActivityBuffered bounds activity between two flushes.
const maxActivityBuffered = 100_000

func newSink(send func(*sock.Msg) bool) *Sink {
	return &Sink{send: send, free: map[freeKey]uint64{}}
}

// FreeCount counts one Plain DNS query decided by identity case 3 (SC 5.2a,
// Counters): protocol udp or tcp, the outcome and the rcode.
func (s *Sink) FreeCount(p commonv1.Protocol, o telemetryv1.FreeOutcome, rcode uint32) {
	s.mu.Lock()
	s.free[freeKey{p, o, rcode}]++
	s.mu.Unlock()
}

// Activity reports a query that passed step 4b (SC 7.6, Activity). Claim and
// sourceIPHash are 16 bytes or empty, never both set.
func (s *Sink) Activity(endpoint [16]byte, label string, claim, sourceIPHash []byte, p commonv1.Protocol, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.activity) >= maxActivityBuffered {
		s.dropped++
		s.actDropped++
		return
	}
	s.activity = append(s.activity, sock.ActivityItem{Endpoint: endpoint[:], Label: label, Claim: claim, SourceIPHash: sourceIPHash, Proto: int32(p), At: at.Unix()})
}

// Outbound reports a LearnedIP, BlockUnblockRequest or BlockKeyRequest for the
// agent to relay. The agent validates it again and drops what it must.
func (s *Sink) Outbound(m *hubv1.NodeMessage) {
	b, err := proto.Marshal(m)
	if err != nil {
		return
	}
	if !s.send(&sock.Msg{Type: sock.TypeOutbound, Outbound: &sock.Outbound{NodeMessage: b}}) {
		s.mu.Lock()
		s.dropped++
		s.mu.Unlock()
	}
}

// Send queues a message for the agent: the P4b answers (grant_res, grant_out,
// proxy_state). It never blocks and says whether the message was queued.
func (s *Sink) Send(m *sock.Msg) bool { return s.send(m) }

// SetStats gives the Sink the function that reads the Heartbeat numbers only dns
// knows (queries a second, cache hits, isolation, resolve health). It is called
// every 5 s.
func (s *Sink) SetStats(f func() sock.Stats) {
	s.mu.Lock()
	s.stats = f
	s.mu.Unlock()
}

// SetUrgent gives the Sink the check for a change of the stats that must not wait for the next
// 5 s: an Endpoint whose DNS has just been cut (p4-nodes 7.6a). It is asked every second.
func (s *Sink) SetUrgent(f func() bool) {
	s.mu.Lock()
	s.urgent = f
	s.mu.Unlock()
}

// SetFreeBindFailed records whether the FREE_IP listeners could not be opened, for the
// agent to raise or end its free_bind_failed alert with the next stats message.
func (s *Sink) SetFreeBindFailed(failed bool) {
	s.mu.Lock()
	s.freeBindSeen, s.freeBindFailed = true, failed
	s.mu.Unlock()
}

// Dropped is how many reports were dropped.
func (s *Sink) Dropped() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped
}

// run flushes every second and sends the stats every 5 s, and at the next second when urgent
// says so.
func (s *Sink) run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	n := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.flush()
		n++
		s.tickStats(n)
	}
}

// tickStats sends the stats on the n-th second if they are due. urgent is asked first: it
// forgets what it was asked about, and the send that follows carries it.
func (s *Sink) tickStats(n int) {
	s.mu.Lock()
	urgent := s.urgent
	s.mu.Unlock()
	if now := urgent != nil && urgent(); now || n%5 == 0 {
		s.sendStats()
	}
}

// sendStats sends the stats message: the Heartbeat numbers only dns knows, the state of the free
// listeners, and the count of activity items dropped before the agent.
func (s *Sink) sendStats() {
	s.mu.Lock()
	f, seen, failed, lost := s.stats, s.freeBindSeen, s.freeBindFailed, s.actDropped
	s.mu.Unlock()
	if f == nil && !seen && lost == 0 {
		return
	}
	var st sock.Stats
	if f != nil {
		st = f()
	}
	st.FreeBindFailed = failed
	st.ActivityDropped = lost
	s.send(&sock.Msg{Type: sock.TypeStats, Stats: &st})
}

func (s *Sink) flush() {
	s.mu.Lock()
	free, act := s.free, s.activity
	s.free, s.activity = map[freeKey]uint64{}, nil
	s.mu.Unlock()
	var items []sock.FreeCount
	for k, v := range free {
		items = append(items, sock.FreeCount{Proto: int32(k.proto), Outcome: int32(k.outcome), Rcode: k.rcode, Count: v})
		if len(items) == sock.MaxItems {
			s.sendFree(items)
			items = nil
		}
	}
	if len(items) > 0 {
		s.sendFree(items)
	}
	for len(act) > 0 {
		n := min(len(act), sock.MaxItems)
		if !s.send(&sock.Msg{Type: sock.TypeActivity, Activity: &sock.Activity{Items: act[:n]}}) {
			s.mu.Lock()
			s.dropped += uint64(len(act))
			s.actDropped += uint64(len(act))
			s.mu.Unlock()
			return
		}
		act = act[n:]
	}
}

func (s *Sink) sendFree(items []sock.FreeCount) {
	if !s.send(&sock.Msg{Type: sock.TypeFreeCounts, FreeCounts: &sock.FreeCounts{Items: items}}) {
		s.mu.Lock()
		s.dropped += uint64(len(items))
		s.mu.Unlock()
	}
}

func addrOf(b []byte) (netip.Addr, bool) {
	ip, ok := netip.AddrFromSlice(b)
	if !ok {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func marshalConfig(c *hubv1.NodeConfig) ([]byte, error) { return proto.Marshal(c) }

var _ = policyv1.RevocationKind_REVOCATION_KIND_ENDPOINT
