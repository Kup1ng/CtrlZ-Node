package xray

// The bound on stalled uploads (p4b-proxy 5.5, "The client ends first"; lane PROXYPLACES).
//
// Xray reads a SOCKS leg and writes the exit in one loop (buf.Copy). While the exit's peer
// takes nothing, that loop stands in the write and never reads the leg again, so the reset
// with which ctrlz-proxy ends a connection is not seen: the exit socket and what is buffered
// in it outlive the connection's place, in no cap, until connIdle (10 min), or for 24 h
// where Xray splices the other direction (`direct`). A tenant whose own site stops reading,
// or stops acknowledging, can leave one behind with every connection. The kernel shows the
// state, so the agent holds these sockets to a number and ends some of those over it.

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"time"
)

const (
	// LimitStalled is the stalled sockets the uid may hold before those over it are ended.
	// A healthy node has a few (an upload to a receiver that pauses). One holds at most
	// tcp_notsent_lowat (128 KiB) unsent on the exit side, what is in flight, and a receive
	// buffer on the SOCKS leg, so the limit is some hundreds of MB of the slots' 1.5 GiB
	// (D31).
	LimitStalled = 1000
	// stalledAge is how long ago a window was found closed before the socket counts (D31).
	stalledAge = 10 * time.Second
	// stalledDataAge is how long data may wait, in flight or not, before the socket counts.
	// A window alone does not show a peer that stops acknowledging: its socket keeps data
	// in flight until the kernel gives up (about 15 min). The age is longer than
	// stalledAge, so a short outage towards an exit marks nothing. It is no longer than
	// this because what is younger is in no bound: at the 222 connections a second that one
	// account may open, 30 s are about 6,700 sockets.
	stalledDataAge = 30 * time.Second
	// stalledProgress is what a socket has to carry to start those times again: a peer
	// that takes a few bytes now and then does not buy its socket more.
	stalledProgress = 64 << 10
)

type stallMark struct {
	since   time.Time // data has waited at every look since then, and little was carried
	shut    time.Time // the first of those looks that found the window closed, or zero
	carried uint64
}

// stalledEnder is a counter that can end the stalled uploads without a count being judged,
// for the looks between two configs of a pass.
type stalledEnder interface {
	EndStalled(ctx context.Context) (int, error)
}

var _ stalledEnder = (*KernelSockets)(nil)

// waiting is true when the socket holds data that the peer has not acknowledged, sent or not.
func (s diagSock) waiting() bool { return s.known && (s.unacked > 0 || s.notsent > 0) }

// closedWindow is true when data waits and nothing is in flight: the peer's window holds
// the socket, not the path.
func (s diagSock) closedWindow() bool { return s.known && s.unacked == 0 && s.notsent > 0 }

// overStalled keeps the marks and returns the sockets to end: what is over LimitStalled of
// those that are stalled, which is a window found closed stalledAge ago, or data waiting
// for stalledDataAge. A mark stays while data waits, whatever the window shows at one look
// (a peer can keep a segment unacknowledged across it); it goes with stalledProgress, when
// nothing waits, and when the socket leaves the dump.
//
// The excess is taken from the remote addresses that hold the most stalled sockets, the
// longest stalled first, so that one site's pile does not end a lone paused upload to
// another. The port is left out: a site has as many of them as it likes.
func (k *KernelSockets) overStalled(all []diagSock, uid uint32, now time.Time) []diagSock {
	k.mu.Lock()
	defer k.mu.Unlock()
	marks := map[uint32]stallMark{}
	type aged struct {
		s     diagSock
		since time.Time
		rank  int // how many its remote still holds when this one is the next to go
	}
	var old []aged
	held := map[netip.Addr]int{}
	for _, s := range all {
		if !s.counted(uid) || !s.waiting() {
			continue
		}
		carried := s.acked + s.recv
		m, ok := k.stalls[s.inode]
		if !ok || carried-m.carried >= stalledProgress {
			m = stallMark{since: now, carried: carried}
		}
		if m.shut.IsZero() && s.closedWindow() {
			m.shut = now
		}
		marks[s.inode] = m
		shut := !m.shut.IsZero() && now.Sub(m.shut) >= stalledAge
		if shut || now.Sub(m.since) >= stalledDataAge {
			old = append(old, aged{s: s, since: m.since})
			held[s.remote.Addr().Unmap()]++
		}
	}
	k.stalls = marks
	if len(old) <= LimitStalled {
		return nil
	}
	slices.SortFunc(old, func(a, b aged) int {
		if c := a.since.Compare(b.since); c != 0 {
			return c
		}
		return bytes.Compare(a.s.id[:], b.s.id[:])
	})
	for i := range old {
		r := old[i].s.remote.Addr().Unmap()
		old[i].rank = held[r]
		held[r]--
	}
	// Stable: among equal ranks the longest stalled stays first.
	slices.SortStableFunc(old, func(a, b aged) int { return b.rank - a.rank })
	over := make([]diagSock, 0, len(old)-LimitStalled)
	for _, a := range old[:len(old)-LimitStalled] {
		over = append(over, a.s)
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
