package xray

// The bound on stalled uploads (p4b-proxy 5.5, "The client ends first"; lane PROXYPLACES, and
// PROXYANSWER for the memory and for CLOSE_WAIT).
//
// Xray reads a SOCKS leg and writes the exit in one loop (buf.Copy). While the exit's peer
// takes nothing, that loop stands in the write and never reads the leg again, so the reset
// with which ctrlz-proxy ends a connection is not seen: the exit socket and what is buffered
// in it outlive the connection's place, in no cap, until connIdle (10 min), or for 24 h
// where Xray splices the other direction (`direct`). A tenant whose own site stops reading,
// or stops acknowledging, can leave one behind with every connection. The kernel shows the
// state, so the agent holds these sockets to a number and to an amount of memory, and ends
// some of those over either. One whose peer has also ended its side, and that carries
// little, is ended whatever the number: Xray closes it once it is idle for 1 s (uplinkOnly of
// 7.4), and the kernel then keeps it with what waits in it under no account. A socket that Xray
// has closed, and that still holds data, is known by the sock id it had or by the slot's cgroup:
// it counts in the memory, and is ended the same way where its peer had ended its side.

import (
	"bytes"
	"cmp"
	"context"
	"math"
	"net/netip"
	"slices"
	"time"
)

const (
	// LimitStalled is the stalled sockets the uid may hold before those over it are ended.
	// A healthy node has a few (an upload to a receiver that pauses).
	LimitStalled = 1000
	// LimitStalledMemory is what the stalled sockets may hold together, a quarter of the
	// slots' 1.5 GiB (D31). The number alone is no bound on it: a peer that stops
	// acknowledging keeps what was in flight as well, up to the 2 MiB of tcp_wmem a socket,
	// so 800 of them, under the number, are more than the slots may hold.
	LimitStalledMemory = 384 << 20
	// legMemory is what the SOCKS leg behind an exit socket can hold in the slot: its
	// receive buffer, twice socksRcvBuf. It is counted beside each socket that Xray holds
	// and may stand in a write to (writeBlocked): a leg fills only then, and no dump shows
	// one that ctrlz-proxy has reset and Xray keeps.
	legMemory = 2 * socksRcvBuf
	// notsentLowat is net.ipv4.tcp_notsent_lowat of the node (packaging/sysctl, wanted by
	// pkgcheck): a write waits once that much is unsent, and is woken below half of it.
	notsentLowat = 128 << 10
	// finFloor is what a socket that its process has closed holds from which it holds data
	// besides our own FIN, whose empty segment takes less.
	finFloor = 4 << 10
	// stalledAge is how long ago a window was found closed before the socket counts (D31),
	// and how long data has to wait, in flight or not, before what the socket holds counts
	// towards LimitStalledMemory.
	stalledAge = 10 * time.Second
	// stalledDataAge is how long data may wait, in flight or not, before the socket counts.
	// A window alone does not show a peer that stops acknowledging: its socket keeps data
	// in flight until the kernel gives up (about 15 min). The age is longer than
	// stalledAge, so a short outage towards an exit marks nothing. It is no longer than
	// this because what is younger is in no bound: at the 222 connections a second that one
	// account may open, 30 s are about 6,700 sockets.
	stalledDataAge = 30 * time.Second
	// peerEndedAge is the age of a socket whose peer has ended its side: the second count
	// that finds it, counts being 5 s apart. Most such sockets Xray has closed by then
	// (LAST_ACK), since it waits only its uplinkOnly of 1 s.
	peerEndedAge = 4 * time.Second
	// stalledProgress is what a socket has to carry to start the times of the number again:
	// a peer that takes a few bytes now and then does not buy its socket more. It does not
	// start the time of the memory again (stallMark.held).
	stalledProgress = 64 << 10
	// slotKept is how long a slot's cgroup is remembered after the last socket of the
	// account was seen in it: longer than a closed socket is kept for a peer that takes
	// nothing.
	slotKept = time.Hour
	// rootCgroup is the id of the root cgroup, which is no slot's: everything on the host
	// that has no unit of its own is in it.
	rootCgroup = 1
)

type stallMark struct {
	since   time.Time // data has waited at every look since then, and little was carried
	shut    time.Time // the first of those looks that found the window closed, or zero
	carried uint64
	// point is where what had been sent and what still waited ended at since, as an offset
	// in the stream: a peer whose acknowledgements pass it has taken all that waited then.
	point uint64
	// held and heldPoint are the same for the memory. They start again only when all that
	// waited then has been taken, never for what was carried: a peer that takes 64 KiB in each age would otherwise keep a socket
	// of 2 MiB out of every bound.
	held      time.Time
	heldPoint uint64
}

// stalledEnder is a counter that can end the stalled uploads without a count being judged,
// for the looks between two configs of a pass.
type stalledEnder interface {
	EndStalled(ctx context.Context) (int, error)
}

var _ stalledEnder = (*KernelSockets)(nil)

// waiting is true when the socket holds data that the peer has not acknowledged, sent or not.
// Once the process has closed it, our own FIN counts as one unsent byte or one segment in
// flight: a lone FIN is no upload, or a site that ends its side and then says nothing would
// have a socket ended, and the operator alerted, with every connection. A last segment that
// carries the FIN with little data is read as a lone one too: it holds next to nothing, and
// the kernel's own rules for orphans end it.
func (s diagSock) waiting() bool {
	if !s.known || s.unacked == 0 && s.notsent == 0 {
		return false
	}
	return !s.closed() || s.unacked > 1 || s.notsent > 1 || s.mem >= finFloor
}

// writeBlocked is true when a write to the socket can be waiting, by the two conditions of the
// kernel (sk_stream_memory_free) at the figures below which it wakes the writer: unsent data of
// half notsentLowat or more, or a send queue over two thirds of the send buffer. A window that
// is closed with little unsent blocks no write: Xray goes on reading the leg.
func (s diagSock) writeBlocked() bool { return s.notsent >= notsentLowat/2 || s.sndFull }

// closedWindow is true when data waits and nothing is in flight: the peer's window holds
// the socket, not the path.
func (s diagSock) closedWindow() bool { return s.known && s.unacked == 0 && s.notsent > 0 }

// sendEnd is stallMark.point for what the socket holds now; where the kernel does not say
// how much it sent, no acknowledgement passes it and only stalledProgress counts.
func (s diagSock) sendEnd() uint64 {
	if !s.sentKnown {
		return math.MaxUint64
	}
	return s.sent + uint64(s.notsent)
}

// leftBehind says whether the socket is one of a slot that Xray has closed while data
// waited. It has no inode and may show no uid: it is known by the sock id that a count saw
// before, or by the cgroup it was made in.
func (k *KernelSockets) leftBehind(s diagSock, uid uint32) bool {
	if !s.closed() || !s.external() {
		return false
	}
	if _, seen := k.stalls[s.id]; seen {
		return true
	}
	_, slot := k.slots[s.cgroup]
	return slot || s.uid == uid
}

// overStalled keeps the marks and returns the sockets to end. A socket is stalled when its
// window was found closed stalledAge ago, or data has waited in it for stalledDataAge. A
// mark stays while data waits, whatever the window shows at one look (a peer can keep a
// segment unacknowledged across it). It starts again with stalledProgress, and when the
// peer has acknowledged all that waited when it began: a stream of small packets has one
// in flight at most looks although each is taken at once. It goes when nothing waits, and
// when the socket leaves the dump.
//
// Ended are, first, every socket whose peer has ended its side, after peerEndedAge. Then
// what is over LimitStalled of the stalled ones, taken from the remote addresses that hold
// the most of them, the longest stalled first, so that one site's pile does not end a lone
// paused upload to another. The port is left out: a site has as many of them as it likes.
// Then, while the sockets that have held, for stalledAge, data that their peer has not all
// taken hold, with the legs behind those whose write can be blocked, more than
// LimitStalledMemory together, some of them are ended: again from the remote that holds the
// most, the largest of its sockets first, so that one site's pile does not end a paused upload
// to another. A short outage towards an exit leaves thousands of sockets with a request or a
// ping in flight, which hold a few KiB each and block no write: a leg counted beside each
// would end them all. The ones Xray has closed have no leg, count here and in nothing else.
func (k *KernelSockets) overStalled(all []diagSock, uid uint32, now time.Time) []diagSock {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.slots == nil {
		k.slots = map[uint64]time.Time{}
	}
	for id, seen := range k.slots {
		if now.Sub(seen) > slotKept {
			delete(k.slots, id)
		}
	}
	for _, s := range all {
		if s.mine(uid) && s.cgroup > rootCgroup {
			k.slots[s.cgroup] = now
		}
	}
	marks := map[[diagIDLen]byte]stallMark{}
	type aged struct {
		s     diagSock
		since time.Time
		rank  int    // how many its remote still holds when this one is the next to go
		mem   uint64 // what the socket holds, and the leg behind it
		share uint64 // how much its remote still holds when this one is the next to go
	}
	var over []diagSock
	var old, holding []aged
	held := map[netip.Addr]int{}
	for _, s := range all {
		mine := s.mine(uid)
		if !mine && !k.leftBehind(s, uid) || !s.waiting() {
			continue
		}
		carried := s.acked + s.recv
		m, ok := k.stalls[s.id]
		if !ok || s.acked > m.heldPoint {
			m.held, m.heldPoint = now, s.sendEnd()
		}
		if !ok || carried-m.carried >= stalledProgress || s.acked > m.point {
			m.since, m.carried, m.point, m.shut = now, carried, s.sendEnd(), time.Time{}
		}
		if !s.sentKnown {
			// A kernel that does not say what it sent: only what is carried can tell.
			m.held = m.since
		}
		if m.shut.IsZero() && s.closedWindow() {
			m.shut = now
		}
		marks[s.id] = m
		// One whose peer has ended its side is ended whatever the number, unless it carries.
		// A healthy upload to a peer that closed its side early must not need its whole
		// buffer taken in peerEndedAge: what a dripping one holds is the memory's to bound.
		if s.peerEnded() && now.Sub(m.since) >= peerEndedAge {
			over = append(over, s)
			continue
		}
		if now.Sub(m.held) >= stalledAge {
			a := aged{s: s, since: m.held, mem: s.mem}
			if mine && s.writeBlocked() {
				a.mem += legMemory
			}
			holding = append(holding, a)
		}
		if !mine || s.state == tcpCloseWait {
			continue
		}
		shut := !m.shut.IsZero() && now.Sub(m.shut) >= stalledAge
		if shut || now.Sub(m.since) >= stalledDataAge {
			old = append(old, aged{s: s, since: m.since})
			held[s.remote.Addr().Unmap()]++
		}
	}
	k.stalls = marks
	longestFirst := func(a, b aged) int {
		if c := a.since.Compare(b.since); c != 0 {
			return c
		}
		return bytes.Compare(a.s.id[:], b.s.id[:])
	}
	gone := map[[diagIDLen]byte]bool{}
	if len(old) > LimitStalled {
		slices.SortFunc(old, longestFirst)
		for i := range old {
			r := old[i].s.remote.Addr().Unmap()
			old[i].rank = held[r]
			held[r]--
		}
		// Stable: among equal ranks the longest stalled stays first.
		slices.SortStableFunc(old, func(a, b aged) int { return b.rank - a.rank })
		for _, a := range old[:len(old)-LimitStalled] {
			over = append(over, a.s)
			gone[a.s.id] = true
		}
	}
	var sum uint64
	holding = slices.DeleteFunc(holding, func(a aged) bool { return gone[a.s.id] })
	for _, a := range holding {
		sum += a.mem
	}
	limit := uint64(LimitStalledMemory)
	if k.memLimit > 0 {
		limit = k.memLimit
	}
	if sum > limit {
		// Of one remote the largest first: an upload that its receiver has paused holds little
		// beside one whose peer left a whole window in flight.
		slices.SortFunc(holding, func(a, b aged) int {
			if c := cmp.Compare(b.mem, a.mem); c != 0 {
				return c
			}
			return longestFirst(a, b)
		})
		left := map[netip.Addr]uint64{}
		for _, a := range holding {
			left[a.s.remote.Addr().Unmap()] += a.mem
		}
		for i := range holding {
			r := holding[i].s.remote.Addr().Unmap()
			holding[i].share = left[r]
			left[r] -= holding[i].mem
		}
		// Stable: among equal shares the larger stays first. The share of a remote falls with
		// each of its sockets, so this takes from whichever holds the most at each step.
		slices.SortStableFunc(holding, func(a, b aged) int { return cmp.Compare(b.share, a.share) })
		for _, a := range holding {
			if sum <= limit {
				break
			}
			over = append(over, a.s)
			sum -= a.mem
		}
	}
	return over
}

// endStalled ends what overStalled picks; it returns how many, and why one could not be.
func (k *KernelSockets) endStalled(ctx context.Context, all []diagSock, uid uint32, now time.Time) (int, error) {
	over := k.overStalled(all, uid, now)
	if len(over) == 0 {
		return 0, nil
	}
	return endTCP(ctx, over)
}

// EndStalled is the part of Count that ends stalled uploads, for the manager's looks during
// a pass. A dump that fails is not its error: the next Count meets the same and judges it.
func (k *KernelSockets) EndStalled(ctx context.Context) (int, error) {
	uid, err := k.lookupUID()
	if err != nil {
		return 0, nil
	}
	all, err := k.dump(ctx, uid, nil)
	if err != nil {
		return 0, nil
	}
	return k.endStalled(ctx, all, uid, k.now())
}
