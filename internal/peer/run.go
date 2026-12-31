package peer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"google.golang.org/grpc/metadata"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// The Grants a node forwarded live in the memory of the peer's dns, which is empty after a restart
// of that process (4.1). The stream says which process it goes to (4.5, "The peer's memory"): the
// server names its own dns's run in the stream's header and ends the streams that named another,
// and the client keeps a stream open and tells its own dns what each one showed. So a restart is
// known within seconds, without a forward that waits for it.

// runHeader is the gRPC metadata of the Forward stream: the run of the server's dns, 32 hex
// digits. A release before this one sends none, and ignores it.
const runHeader = "ctrlz-dns-run"

// runOf reads the run that a stream's header names, false when it names none.
func runOf(md metadata.MD) (run [16]byte, ok bool) {
	v := md.Get(runHeader)
	if len(v) != 1 || len(v[0]) != 2*len(run) {
		return run, false
	}
	_, err := hex.Decode(run[:], []byte(v[0]))
	return run, err == nil
}

// watch counts a stream among those a new dns process ends, and gives it the run to name. Both
// under one lock, so that a process that connects now either is named or finds the stream here.
func (p *Peer) watch(st *inStream) {
	p.imu.Lock()
	defer p.imu.Unlock()
	st.run, _ = p.cfg.DNS.Run()
	p.streams[st] = struct{}{}
}

// onRun ends the streams that named another dns process than the one now connected, or none: what
// the sender learnt over them is of a table that is gone, and the next stream says which holds now.
// A dns that is away, or back as the same process, ends nothing.
func (p *Peer) onRun() {
	p.imu.Lock()
	defer p.imu.Unlock()
	run, ok := p.cfg.DNS.Run()
	if !ok {
		return
	}
	for st := range p.streams {
		if st.run != run {
			close(st.stale)
			delete(p.streams, st)
		}
	}
}

// tellRun tells our dns which dns process a stream goes to, before the first answer of the stream
// is reported: dns drops what an earlier run taught it before it takes anything from this one.
func (p *Peer) tellRun(oc *outConn) {
	md, err := oc.st.Header()
	if err != nil || md == nil {
		return // the stream ended before any header: Recv says why
	}
	run, ok := runOf(md)
	if !ok {
		// The peer's release before this one names no run, and neither does a peer whose dns has
		// not connected yet. Each such stream counts as a run of its own, so that what ends it (a
		// restart of the peer's agent, an upgrade of the node) is still noticed.
		rand.Read(run[:])
	}
	// Publish keeps the order of the messages to dns, so it goes ahead of the answers.
	_ = p.cfg.DNS.Publish(&sock.Msg{Type: sock.TypePeerRun,
		PeerRun: &sock.PeerRun{Node: append([]byte(nil), oc.node[:]...), Run: run[:]}})
}

// keepStream opens the stream to the pair peer when there is none, without a forward to send. Only
// sendLoop calls it.
func (p *Peer) keepStream(ctx context.Context) {
	e := p.environ()
	if e == nil || ctx.Err() != nil {
		return
	}
	v := p.view()
	peer := v.peerLive()
	// With no address of either end there is nothing to dial, and no failure to count.
	if peer == nil || !peer.addr.IsValid() || !e.BindIP().IsValid() {
		return
	}
	if !p.lockSettled(ctx) {
		return
	}
	p.paceFor(peer)
	wait := p.cur != nil || p.cfg.Now().Before(p.openAt)
	p.omu.Unlock()
	if !wait {
		p.open(ctx, peer)
	}
}

// lockSettled takes omu once no stream is between being dropped and being paced: a stream stops
// being the current one before its reader has called streamEnded, and a dial weighed in that gap
// would be weighed against the pace of the stream before. False, with omu not held, when ctx ended
// first. Only sendLoop calls it, so no new reader starts behind its back.
func (p *Peer) lockSettled(ctx context.Context) bool {
	for {
		p.omu.Lock()
		last := p.reading
		if p.cur != nil || last == nil {
			return true
		}
		select {
		case <-last:
			return true
		default:
		}
		p.omu.Unlock()
		select {
		case <-last:
		case <-ctx.Done():
			return false
		}
	}
}

// paceFor starts the pacing again for another node: what the last one cost is no reason to wait
// for this one. omu is held.
func (p *Peer) paceFor(peer *node) {
	if p.pacedFor != peer.id {
		p.pacedFor, p.openStep, p.openAt = peer.id, 0, time.Time{}
		p.shorts, p.fwdAt = 0, time.Time{}
	}
}

// holdOpen puts off the next stream that no forward asks for: 1 s, doubled up to 30 s. omu is
// held.
func (p *Peer) holdOpen() {
	p.openStep = min(max(2*p.openStep, time.Second), maxBackoff)
	p.openAt = p.cfg.Now().Add(p.openStep)
}

// streamEnded paces the reopening of a stream that ended. Only a stream that lived 30 s starts the
// pace again, so a server that ends each stream at once is dialled no faster than one that cannot
// be reached. One short stream still lets a forward dial at once, since a single restart of the
// peer's dns ends one; from the second in a row a forward waits too, or a peer that takes each
// forward's stream and ends it would have this node in one handshake after another.
//
// A forward's wait counts the short streams alone. The stream's own step (openStep) is doubled by
// failed dials too, and a dial that works does not take it back: after a peer was away for half a
// minute, as in an upgrade of the other node, it stands at 30 s, and two short streams would then
// leave every holder of that half minute alone on this node.
func (p *Peer) streamEnded(oc *outConn) {
	p.omu.Lock()
	defer p.omu.Unlock()
	if p.cfg.Now().Sub(oc.opened) >= maxBackoff {
		p.openStep, p.shorts, p.fwdAt = 0, 0, time.Time{}
		p.holdOpen()
		return
	}
	p.holdOpen()
	if p.shorts++; p.shorts > 1 {
		// 2 s, 4 s, 8 s, 16 s, then 30 s. The shift is bounded, so the count may grow.
		p.fwdAt = p.cfg.Now().Add(min(time.Second<<min(p.shorts-1, 5), maxBackoff))
	}
}

func (p *Peer) pokeDial() {
	select {
	case p.dialWake <- struct{}{}:
	default:
	}
}
