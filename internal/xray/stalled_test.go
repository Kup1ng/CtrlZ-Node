package xray

// The bound on stalled uploads (p4b-proxy 5.5 and 15.15, lane PROXYPLACES): which sockets are
// ended is judged here on made dumps, on any host. That the kernel reports a closed window in
// these fields and ends a socket on the request is sockdiag_linux_test.go's, and that a real
// Xray leaves such a socket behind is stalled_xraylab_test.go's.

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
)

const stallUID = 1005

func stalledSock(n int) diagSock {
	s := diagSock{uid: stallUID, inode: uint32(n + 1), state: tcpEstablished, family: afInet,
		remote: netip.MustParseAddrPort("198.51.100.7:443"), known: true, notsent: 1000}
	binary.BigEndian.PutUint32(s.id[:], uint32(n))
	return s
}

func stalledSocks(from, to int) []diagSock {
	var out []diagSock
	for n := from; n < to; n++ {
		out = append(out, stalledSock(n))
	}
	return out
}

// Mutations: no limit (every old stalled socket ended); no age; the newest ended first.
func TestStalledUploadsOverTheLimitAreEndedOldestFirst(t *testing.T) {
	k := &KernelSockets{}
	t0 := time.Unix(1000, 0)
	// Three that stalled first, with the ids that sort last.
	first := stalledSocks(5000, 5003)
	if got := k.overStalled(first, stallUID, t0); len(got) != 0 {
		t.Fatalf("%d ended at first sight", len(got))
	}
	all := append(stalledSocks(0, LimitStalled), first...)
	t1 := t0.Add(stalledAge / 2)
	k.overStalled(all, stallUID, t1)
	if got := k.overStalled(all, stallUID, t0.Add(stalledAge)); len(got) != 0 {
		t.Fatalf("%d ended while only three were old", len(got))
	}
	got := k.overStalled(all, stallUID, t1.Add(stalledAge))
	if len(got) != 3 {
		t.Fatalf("%d ended, want the 3 over the limit", len(got))
	}
	for _, s := range got {
		if s.inode <= 5000 {
			t.Fatalf("ended inode %d, want the three that stalled first", s.inode)
		}
	}
}

// Mutations: a socket with nothing that waits, with no tcp_info, on loopback or of another
// account counted.
func TestOnlyASocketWithDataThatWaitsIsStalled(t *testing.T) {
	for name, mod := range map[string]func(*diagSock){
		"nothing waits": func(s *diagSock) { s.notsent = 0 },
		"no tcp_info":   func(s *diagSock) { s.known = false },
		"loopback":      func(s *diagSock) { s.remote = netip.MustParseAddrPort("127.0.0.1:443") },
		"other account": func(s *diagSock) { s.uid = stallUID + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			k := &KernelSockets{}
			all := stalledSocks(0, LimitStalled+5)
			for i := range all {
				mod(&all[i])
			}
			k.overStalled(all, stallUID, time.Unix(1000, 0))
			if got := k.overStalled(all, stallUID, time.Unix(1000, 0).Add(2*stalledDataAge)); len(got) != 0 {
				t.Fatalf("%d ended", len(got))
			}
		})
	}
}

// A peer that stops acknowledging keeps data in flight and never shows a closed window.
// Mutations: data in flight counted as a closed window (a short outage towards an exit is
// cut); data in flight never counted; the two kinds counted apart, each with the limit.
func TestDataThatStaysInFlightCountsAfterTheLongerAge(t *testing.T) {
	t0 := time.Unix(1000, 0)
	inFlight := func(all []diagSock) []diagSock {
		for i := range all {
			all[i].unacked = 1
		}
		return all
	}
	for name, all := range map[string][]diagSock{
		"with unsent data": inFlight(stalledSocks(0, LimitStalled+5)),
		"all of it sent": func() []diagSock {
			all := inFlight(stalledSocks(0, LimitStalled+5))
			for i := range all {
				all[i].notsent = 0
			}
			return all
		}(),
		"beside closed windows": append(inFlight(stalledSocks(0, 600)), stalledSocks(600, LimitStalled+5)...),
	} {
		t.Run(name, func(t *testing.T) {
			k := &KernelSockets{}
			k.overStalled(all, stallUID, t0)
			if got := k.overStalled(all, stallUID, t0.Add(stalledDataAge-time.Second)); len(got) != 0 {
				t.Fatalf("%d ended before the longer age", len(got))
			}
			if got := k.overStalled(all, stallUID, t0.Add(stalledDataAge)); len(got) != 5 {
				t.Fatalf("%d ended, want the 5 over the limit", len(got))
			}
		})
	}
}

// Mutations: any byte starts the age again (a peer that drips keeps its socket); the mark
// dropped by one look that finds a segment in flight; the mark kept when nothing waited.
func TestOnlyRealProgressStartsTheStallAgain(t *testing.T) {
	t0 := time.Unix(1000, 0)
	for name, tc := range map[string]struct {
		mod  func(*diagSock)
		over int
	}{
		"a drip":              {func(s *diagSock) { s.acked = stalledProgress - 1 }, 1},
		"progress":            {func(s *diagSock) { s.acked = stalledProgress }, 0},
		"received":            {func(s *diagSock) { s.recv = stalledProgress }, 0},
		"a segment in flight": {func(s *diagSock) { s.unacked = 1 }, 1},
		"nothing waited":      {func(s *diagSock) { s.notsent = 0 }, 0},
	} {
		t.Run(name, func(t *testing.T) {
			k := &KernelSockets{}
			all := stalledSocks(0, LimitStalled+1)
			k.overStalled(all, stallUID, t0)
			moved := append([]diagSock(nil), all...)
			tc.mod(&moved[0])
			k.overStalled(moved, stallUID, t0.Add(stalledAge/2))
			// At the next look the window is closed again, with data unsent.
			moved[0].unacked, moved[0].notsent = 0, 1000
			if got := k.overStalled(moved, stallUID, t0.Add(stalledAge)); len(got) != tc.over {
				t.Fatalf("%d ended, want %d", len(got), tc.over)
			}
		})
	}
}

// One site with its pile does not end a paused upload to another address, however many
// ports it spreads over.
// Mutations: the longest stalled taken first whatever the remote; a remote told apart by
// its port.
func TestTheRemoteWithTheMostStalledSocketsPaysFirst(t *testing.T) {
	k := &KernelSockets{}
	t0 := time.Unix(1000, 0)
	lone := stalledSock(9000)
	lone.remote = netip.MustParseAddrPort("203.0.113.9:443")
	k.overStalled([]diagSock{lone}, stallUID, t0)
	all := stalledSocks(0, LimitStalled+1)
	for i := range all {
		all[i].remote = netip.AddrPortFrom(all[i].remote.Addr(), uint16(1000+i))
	}
	all = append(all, lone)
	t1 := t0.Add(time.Second)
	k.overStalled(all, stallUID, t1)
	got := k.overStalled(all, stallUID, t1.Add(stalledAge))
	if len(got) != 2 {
		t.Fatalf("%d ended, want the 2 over the limit", len(got))
	}
	for _, s := range got {
		if s.inode == lone.inode {
			t.Fatal("the lone paused upload to another address was ended")
		}
	}
}

// The fields the rule reads, and the request that names a socket to the kernel, over the
// wire layout.
func TestTheStalledFieldsAndTheDestroyRequest(t *testing.T) {
	m := diagMsg(afInet, tcpEstablished, netip.MustParseAddr("198.51.100.7"), 443, stallUID, 9, u64(5))
	info := nlHdrLen + diagMsgLen + 4 + 16 + 4 // past the meminfo attribute and tcp_info's header
	nativeEndian.PutUint32(m[info+tcpiUnacked:], 3)
	nativeEndian.PutUint64(m[info+tcpiBytesAcked:], 77)
	nativeEndian.PutUint32(m[info+tcpiNotsentBytes:], 4096)
	for i := range diagIDLen - 4 {
		m[nlHdrLen+diagIDOff+4+i] = byte(i + 1) // past idiag_sport and dport
	}
	socks, err := parseDiag(m, nil)
	if err != nil || len(socks) != 1 {
		t.Fatalf("%d sockets, %v", len(socks), err)
	}
	s := socks[0]
	if s.unacked != 3 || s.acked != 77 || s.notsent != 4096 || s.recv != 5 || s.family != afInet {
		t.Fatalf("parsed %+v", s)
	}
	req := destroyRequest(s, 8)
	if nativeEndian.Uint16(req[4:]) != sockDestroy || nativeEndian.Uint16(req[6:]) != 5 || req[nlHdrLen] != afInet || req[nlHdrLen+1] != 6 {
		t.Fatalf("request header %x", req[:nlHdrLen+8])
	}
	if !bytes.Equal(req[nlHdrLen+8:], m[nlHdrLen+diagIDOff:nlHdrLen+diagIDOff+diagIDLen]) {
		t.Fatal("the request does not carry the socket's own id and cookie")
	}

	ack := make([]byte, nlHdrLen+4)
	nativeEndian.PutUint16(ack[4:], nlmsgError)
	nativeEndian.PutUint32(ack[8:], 8)
	refused := int32(-1)
	nativeEndian.PutUint32(ack[nlHdrLen:], uint32(refused))
	if errno, ok := ackErrno(ack, 8); !ok || errno != 1 {
		t.Fatalf("errno %d, %v", errno, ok)
	}
	if _, ok := ackErrno(ack, 9); ok {
		t.Fatal("the answer to another request was taken")
	}
}

type countOf struct{ c SockCounts }

func (f countOf) Count(context.Context) (SockCounts, error) { return f.c, nil }

// Mutation: the count's ending of sockets, or its failure to, said nowhere.
func TestAnEndedStalledUploadIsSaid(t *testing.T) {
	r := newRig(t, nil)
	r.opts.Sockets = countOf{SockCounts{Ended: 2}}
	r.m = r.newManager()
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.eventually("the alert", func() bool { return r.alerts.Count(alert.XrayUploadStalled) > 0 })
}

// A peer that stops acknowledging keeps a window's worth in flight: a few hundred such sockets,
// far under the number, hold more than the slots may.
//
// Mutations it catches: no bound on the memory; memory counted only once the number counts the
// socket (30 s in flight); the smallest ended first; everything ended once over.
func TestStalledUploadsAreBoundedByTheirMemory(t *testing.T) {
	const small, large = 64 << 10, 2 << 20
	k := &KernelSockets{}
	t0 := time.Unix(1000, 0)
	all := stalledSocks(0, 500)
	var sum uint64
	for i := range all {
		all[i].unacked, all[i].notsent, all[i].mem = 1, notsentLowat, small
		if i >= 200 {
			all[i].mem = large
		}
		sum += all[i].mem + legMemory
	}
	k.overStalled(all, stallUID, t0)
	if got := k.overStalled(all, stallUID, t0.Add(stalledAge-time.Second)); len(got) != 0 {
		t.Fatalf("%d ended before the age", len(got))
	}
	for _, s := range k.overStalled(all, stallUID, t0.Add(stalledAge)) {
		if s.mem != large {
			t.Fatalf("a socket that holds %d bytes was ended while larger ones stay", s.mem)
		}
		sum -= s.mem + legMemory
	}
	if sum > LimitStalledMemory || sum+large+legMemory <= LimitStalledMemory {
		t.Fatalf("%d bytes left, want just under %d", sum, LimitStalledMemory)
	}
}

// A live stream of small packets has one in flight at most looks, and each is taken at once: it
// is not stalled however little it carries, beside sockets to the same address that are.
//
// Mutation it catches: progress judged by the 64 KiB alone, which a stream of 1 KB/s needs a
// minute for, so it was ended before the sockets of the one who filled the limit.
func TestAStreamWhosePacketsAreTakenIsNeverStalled(t *testing.T) {
	k := &KernelSockets{}
	t0 := time.Unix(1000, 0)
	// The stream sorts first among equals, so a rule that marks it ends it.
	stream := stalledSock(0)
	stream.notsent, stream.unacked, stream.sentKnown = 0, 1, true
	stalls := stalledSocks(1, LimitStalled+2)
	for look := range 24 {
		// 1 KB/s: between two looks 5,000 bytes went out and were taken, and 200 are on their way.
		stream.acked = uint64(look)*5000 + 1
		stream.sent = uint64(look)*5000 + 200
		got := k.overStalled(append([]diagSock{stream}, stalls...), stallUID, t0.Add(time.Duration(look)*5*time.Second))
		for _, s := range got {
			if s.inode == stream.inode {
				t.Fatalf("the stream was ended at look %d", look)
			}
		}
		if look >= 2 && len(got) != 1 {
			t.Fatalf("look %d: %d ended, want the 1 stalled socket over the limit", look, len(got))
		}
	}
}

// A peer that takes a little of what waits does not start its socket again: only one that has
// taken all of it, or carried 64 KiB.
//
// Mutations it catches: what had been sent left out of the point (data in flight counted as
// taken at the next byte); what waited unsent left out of it (a blocked write freed by a trickle).
func TestATrickleDoesNotTakeWhatWaited(t *testing.T) {
	for name, mod := range map[string]func(*diagSock){
		"in flight": func(s *diagSock) { s.notsent, s.unacked = 0, 4 },
		"unsent":    func(s *diagSock) { s.notsent = 128 << 10 },
	} {
		t.Run(name, func(t *testing.T) {
			k := &KernelSockets{}
			t0 := time.Unix(1000, 0)
			all := stalledSocks(0, LimitStalled+1)
			for i := range all {
				mod(&all[i])
				all[i].sentKnown, all[i].sent, all[i].acked = true, 10_000, 5_001
				if all[i].unacked == 0 {
					all[i].sent = 5_000 // nothing in flight
				}
			}
			got := 0
			for look := range 7 {
				for i := range all {
					all[i].acked += 100
					if all[i].unacked == 0 {
						all[i].sent += 100
					}
				}
				got = len(k.overStalled(all, stallUID, t0.Add(time.Duration(look)*5*time.Second)))
			}
			if got != 1 {
				t.Fatalf("%d ended after 30 s of a trickle, want the 1 over the limit", got)
			}
		})
	}
}

// Xray closes the socket of a peer that has ended its side 10 s later, and the kernel then
// keeps it with what waits under no account. So it is ended at the second count, however few
// there are.
//
// Mutations it catches: CLOSE_WAIT left out; ended only over a limit; the age of the others.
func TestASocketWhosePeerEndedItsSideIsEndedAtTheSecondCount(t *testing.T) {
	k := &KernelSockets{}
	t0 := time.Unix(1000, 0)
	all := stalledSocks(0, 6)
	for i := range all {
		all[i].state = tcpCloseWait
	}
	all[3].unacked = 1                          // its data is in flight and the window not shut
	all[4].state = tcpEstablished               // has not ended its side
	all[5].sentKnown, all[5].sent = true, 5_000 // still takes what it is sent
	all[5].acked = 1_001
	if got := k.overStalled(all, stallUID, t0); len(got) != 0 {
		t.Fatalf("%d ended at first sight", len(got))
	}
	all[5].sent, all[5].acked = 9_000, 7_001
	if got := k.overStalled(all, stallUID, t0.Add(3*time.Second)); len(got) != 0 {
		t.Fatalf("%d ended before the age", len(got))
	}
	all[5].sent, all[5].acked = 12_000, 10_001
	var ended []uint32
	for _, s := range k.overStalled(all, stallUID, t0.Add(5*time.Second)) {
		ended = append(ended, s.inode)
	}
	if !slices.Equal(ended, []uint32{1, 2, 3, 4}) {
		t.Fatalf("ended %v, want the four that ended their side and take nothing", ended)
	}
}

// Xray waits only its uplinkOnly of 1 s after a peer has ended its side, so the count most often
// meets such a socket closed already (LAST_ACK, or CLOSING), with no uid and no inode. It is ended
// at the second count like one Xray still holds. One whose peer has not ended its side (FIN_WAIT1)
// is left to the memory bound, and so is one that carries.
//
// Mutations it catches: CLOSE_WAIT alone taken for an ended peer; every closed socket ended.
func TestASocketThatXrayClosedToAnEndedPeerIsEndedAtTheSecondCount(t *testing.T) {
	const slot = 77
	k := &KernelSockets{}
	t0 := time.Unix(1000, 0)
	live := stalledSock(5000) // shows the slot's cgroup
	live.cgroup, live.notsent = slot, 0
	all := stalledSocks(0, 4)
	for i, state := range []uint8{tcpLastAck, tcpClosing, tcpFinWait1, tcpLastAck} {
		all[i].uid, all[i].inode, all[i].state, all[i].cgroup = 0, 0, state, slot
	}
	all[3].sentKnown, all[3].sent, all[3].acked = true, 5_000, 1_001 // still takes what it is sent
	all = append(all, live)
	if got := k.overStalled(all, stallUID, t0); len(got) != 0 {
		t.Fatalf("%d ended at first sight", len(got))
	}
	all[3].sent, all[3].acked = 5_000+2*stalledProgress, 1_001+2*stalledProgress
	var ended []uint32
	for _, s := range k.overStalled(all, stallUID, t0.Add(5*time.Second)) {
		ended = append(ended, binary.BigEndian.Uint32(s.id[:]))
	}
	slices.Sort(ended)
	if !slices.Equal(ended, []uint32{0, 1}) {
		t.Fatalf("ended %v, want the two Xray closed to a peer that had ended its side", ended)
	}
}

// The memory of a socket and what it has sent, over the wire layout.
//
// Mutations it catches: the memory read from another value of the array; the retransmitted
// bytes counted as new ones.
func TestTheMemoryAndTheSentBytesAreRead(t *testing.T) {
	m := diagMsg(afInet, tcpCloseWait, netip.MustParseAddr("198.51.100.7"), 443, stallUID, 9, nil)
	mem := make([]byte, 4+4*9)
	nativeEndian.PutUint16(mem[0:], uint16(len(mem)))
	nativeEndian.PutUint16(mem[2:], inetDiagSKMemInfo)
	for i, v := range []uint32{100, 9999, 9999, 9999, 9999, 200, 9999, 9999, 9999} {
		nativeEndian.PutUint32(mem[4+4*i:], v)
	}
	info := make([]byte, 4+tcpiBytesRetrans+8)
	nativeEndian.PutUint16(info[0:], uint16(len(info)))
	nativeEndian.PutUint16(info[2:], inetDiagInfo)
	nativeEndian.PutUint64(info[4+tcpiBytesSent:], 500)
	nativeEndian.PutUint64(info[4+tcpiBytesRetrans:], 100)
	m = append(append(m, mem...), info...)
	nativeEndian.PutUint32(m, uint32(len(m)))
	socks, err := parseDiag(m, nil)
	if err != nil || len(socks) != 1 {
		t.Fatalf("%d sockets, %v", len(socks), err)
	}
	if s := socks[0]; s.mem != 300 || s.sent != 400 || !s.sentKnown || s.state != tcpCloseWait || s.sndFull {
		t.Fatalf("parsed %+v", s)
	}
	// The send buffer is the fourth value: 200 queued is over two thirds of 299 and not of 300.
	for sndbuf, full := range map[uint32]bool{299: true, 300: false} {
		nativeEndian.PutUint32(m[len(m)-len(info)-len(mem)+4+4*skMemSndbuf:], sndbuf)
		socks, err := parseDiag(m, nil)
		if err != nil || len(socks) != 1 || socks[0].sndFull != full {
			t.Fatalf("a send buffer of %d: %+v, %v", sndbuf, socks, err)
		}
	}
}

// A site that takes 64 KiB in each age is never stalled for the number, and holds up to 2 MiB a
// socket all the while, whether or not it has ended its side. The memory does not ask how much it
// carried, only whether it has taken all that waited.
//
// Mutations it catches: the memory's mark started again by what was carried; an ended peer left
// out of the memory.
func TestADrippingSiteIsBoundedByItsMemory(t *testing.T) {
	const size = 2 << 20
	drip := func(state uint8, every time.Duration) (ended []diagSock, sum uint64) {
		k := &KernelSockets{}
		t0 := time.Unix(1000, 0)
		all := stalledSocks(0, 400)
		for i := range all {
			all[i].state, all[i].mem, all[i].notsent = state, size, size
			all[i].sentKnown, all[i].sent, all[i].acked = true, 8<<20, 8<<20+1
			sum += size + legMemory
		}
		for look := 0; look <= 2; look++ {
			ended = k.overStalled(all, stallUID, t0.Add(time.Duration(look)*5*time.Second))
			// Between two looks the site takes this much, and as much again is written.
			took := uint64(stalledProgress) * uint64(5*time.Second) / uint64(every)
			for i := range all {
				all[i].acked += took
				all[i].sent += took
			}
			if look < 2 && len(ended) != 0 {
				t.Fatalf("look %d: %d ended before the age", look, len(ended))
			}
		}
		return ended, sum
	}
	// 64 KiB in each age of the number rule, and of the rule for a peer that has ended its side.
	for _, c := range []struct {
		state uint8
		every time.Duration
	}{{tcpEstablished, 10 * time.Second}, {tcpCloseWait, 4 * time.Second}} {
		ended, sum := drip(c.state, c.every)
		if left := sum - uint64(len(ended))*(size+legMemory); left > LimitStalledMemory || left+size+legMemory <= LimitStalledMemory {
			t.Fatalf("state %d: %d bytes left after %d were ended, want just under %d", c.state, left, len(ended), LimitStalledMemory)
		}
	}
}

// A socket that Xray has closed while data waited has no uid and no inode. It is known by the sock
// id a look saw before, or by the slot's cgroup, and its memory is in the sum.
//
// Mutations it catches: closed sockets left out; known by the id alone; the root cgroup taken for a
// slot's; a closed socket of another unit taken.
func TestASocketThatXrayClosedCountsInTheMemory(t *testing.T) {
	const size, slot, other = 2 << 20, 77, 88
	k := &KernelSockets{memLimit: 1}
	t0 := time.Unix(1000, 0)
	closed := func(n int, cgroup uint64) diagSock {
		s := stalledSock(n)
		s.uid, s.inode, s.state, s.cgroup, s.mem = 0, 0, tcpFinWait1, cgroup, size
		return s
	}
	seen := stalledSock(1)
	seen.cgroup, seen.mem = slot, size
	rooted := stalledSock(2) // a tool run as the account outside any unit
	rooted.cgroup, rooted.notsent = rootCgroup, 0
	if got := k.overStalled([]diagSock{seen, rooted}, stallUID, t0); len(got) != 0 {
		t.Fatalf("%d ended at first sight", len(got))
	}
	// Xray closes the first; a second one was made and closed between two looks.
	gone := closed(1, 0)
	lastAck := closed(3, slot)
	lastAck.state = tcpLastAck
	all := []diagSock{gone, closed(4, slot), lastAck, closed(5, rootCgroup), closed(6, other), closed(7, 0)}
	k.overStalled(all, stallUID, t0.Add(time.Second))
	var ended []uint32
	for _, s := range k.overStalled(all, stallUID, t0.Add(time.Second+stalledAge)) {
		ended = append(ended, binary.BigEndian.Uint32(s.id[:]))
	}
	slices.Sort(ended)
	if !slices.Equal(ended, []uint32{1, 3, 4}) {
		t.Fatalf("ended %v, want the one seen before and the two of the slot's cgroup", ended)
	}
}

// What a closed socket is told by, over the wire layout.
//
// Mutation it catches: the cgroup not read, or read from another attribute.
func TestTheCgroupOfASocketIsRead(t *testing.T) {
	m := diagMsg(afInet, tcpFinWait1, netip.MustParseAddr("198.51.100.7"), 443, 0, 0, nil)
	attr := make([]byte, 4+8)
	nativeEndian.PutUint16(attr[0:], uint16(len(attr)))
	nativeEndian.PutUint16(attr[2:], inetDiagCgroupID)
	nativeEndian.PutUint64(attr[4:], 0x1234567890)
	m = append(m, attr...)
	nativeEndian.PutUint32(m, uint32(len(m)))
	socks, err := parseDiag(m, nil)
	if err != nil || len(socks) != 1 {
		t.Fatalf("%d sockets, %v", len(socks), err)
	}
	if s := socks[0]; s.cgroup != 0x1234567890 || !s.closed() || !s.external() {
		t.Fatalf("parsed %+v", s)
	}
}

// An upload that carries on to a peer that has ended its side early is healthy while it carries,
// though its buffer takes far longer than peerEndedAge to be all taken.
//
// Mutation it catches: the ended peer judged by the memory's mark.
func TestAnUploadThatCarriesToAnEndedPeerIsKept(t *testing.T) {
	k := &KernelSockets{}
	t0 := time.Unix(1000, 0)
	all := stalledSocks(0, 1)
	all[0].state, all[0].mem, all[0].notsent = tcpCloseWait, 2<<20, 2<<20
	all[0].sentKnown, all[0].sent, all[0].acked = true, 8<<20, 8<<20+1
	for look := 0; look < 6; look++ {
		if got := k.overStalled(all, stallUID, t0.Add(time.Duration(look)*5*time.Second)); len(got) != 0 {
			t.Fatalf("look %d: an upload that carries was ended", look)
		}
		all[0].acked += 2 * stalledProgress
		all[0].sent += 2 * stalledProgress
	}
}

// The SOCKS leg behind each exit socket holds what waits in it in the slot too, and after
// ctrlz-proxy has reset it no dump shows it: it counts beside every socket that Xray holds,
// and beside none that Xray has closed, whose leg is closed with it.
//
// Mutations it catches: the legs left out of the sum; a leg counted beside a closed socket.
func TestTheLegBehindAStalledSocketCountsInItsMemory(t *testing.T) {
	const size, n = 300 << 10, 800
	k := &KernelSockets{}
	t0 := time.Unix(1000, 0)
	all := stalledSocks(0, n)
	for i := range all {
		all[i].unacked, all[i].notsent, all[i].mem = 1, notsentLowat, size
	}
	if n*size > LimitStalledMemory {
		t.Fatal("the exit sockets alone are over: the case proves nothing")
	}
	k.overStalled(all, stallUID, t0)
	ended := k.overStalled(all, stallUID, t0.Add(stalledAge))
	left := uint64(n-len(ended)) * (size + legMemory)
	if left > LimitStalledMemory || left+size+legMemory <= LimitStalledMemory {
		t.Fatalf("%d ended, %d bytes left with their legs, want just under %d", len(ended), left, LimitStalledMemory)
	}

	const slot, big = 77, 2 << 20
	k = &KernelSockets{}
	live := stalledSock(5000)
	live.cgroup, live.notsent = slot, 0
	gone := stalledSocks(0, LimitStalledMemory/big-2)
	for i := range gone {
		gone[i].uid, gone[i].inode, gone[i].state, gone[i].cgroup, gone[i].mem = 0, 0, tcpFinWait1, slot, big
		gone[i].notsent = notsentLowat
	}
	gone = append(gone, live)
	k.overStalled(gone, stallUID, t0)
	if got := k.overStalled(gone, stallUID, t0.Add(stalledAge)); len(got) != 0 {
		t.Fatalf("%d closed sockets ended that are under the bound without a leg", len(got))
	}
}

// A short outage towards an exit: every connection that sent something in it, a request or an
// HTTP/2 ping, has a segment in flight and nothing unsent. Its write is not blocked and its leg
// holds nothing, so thousands of them hold a few MiB and TCP carries them over.
//
// Mutation it catches: the leg charged beside a socket whose write is not blocked, which would
// put 5,000 of them at 1.25 GiB and end most of them.
func TestAShortOutageTowardsAnExitEndsNothing(t *testing.T) {
	k := &KernelSockets{}
	t0 := time.Unix(1000, 0)
	all := stalledSocks(0, 5000)
	for i := range all {
		all[i].unacked, all[i].notsent, all[i].mem = 1, 0, 2<<10
	}
	for _, at := range []time.Duration{0, 5, 10, 15} {
		if got := k.overStalled(all, stallUID, t0.Add(at*time.Second)); len(got) != 0 {
			t.Fatalf("%d healthy connections ended %d s into the outage", len(got), at)
		}
	}
}

// A write waits on a full send buffer as much as on unsent data: a socket whose window had grown
// has all of it in flight and nothing unsent. Below the kernel's two conditions no write waits,
// whatever the window shows.
//
// Mutations it catches: the send buffer left out of the condition, or the unsent data; the leg
// charged for a closed window with little unsent.
func TestTheLegCountsBesideAWriteThatCanBeWaiting(t *testing.T) {
	const size, n = 300 << 10, 800
	for name, tc := range map[string]struct {
		mod     func(*diagSock)
		blocked bool
	}{
		"a full send buffer":             {func(s *diagSock) { s.unacked, s.notsent, s.sndFull = 4, 0, true }, true},
		"half the lowat unsent":          {func(s *diagSock) { s.notsent = notsentLowat / 2 }, true},
		"less than that":                 {func(s *diagSock) { s.notsent = notsentLowat/2 - 1 }, false},
		"a closed window, little unsent": {func(s *diagSock) { s.unacked, s.notsent = 0, 1000 }, false},
	} {
		t.Run(name, func(t *testing.T) {
			k := &KernelSockets{}
			t0 := time.Unix(1000, 0)
			all := stalledSocks(0, n)
			for i := range all {
				all[i].mem = size
				tc.mod(&all[i])
			}
			k.overStalled(all, stallUID, t0)
			got := len(k.overStalled(all, stallUID, t0.Add(stalledAge)))
			want := 0
			if tc.blocked {
				want = n - LimitStalledMemory/(size+legMemory)
			}
			if got != want {
				t.Fatalf("%d ended, want %d", got, want)
			}
		})
	}
}

// Our own FIN counts as a segment in flight, or one unsent byte, once Xray has closed the socket.
// A site that ends its side and then says nothing leaves such a socket with no upload in it: it is
// no stalled upload, and ending it would raise the alert for every connection of that site.
//
// Mutations it catches: a lone FIN taken for data that waits; data behind a FIN taken for none.
func TestALoneFinIsNoStalledUpload(t *testing.T) {
	const slot, segment = 77, 2304 // what an empty segment takes, about
	for name, tc := range map[string]struct {
		unacked, notsent uint32
		mem              uint64
		ended            bool
	}{
		"the FIN in flight":           {unacked: 1, mem: segment},
		"the FIN not sent yet":        {notsent: 1, mem: segment},
		"a segment and the FIN":       {unacked: 2, mem: 2 * segment, ended: true},
		"data with the FIN, unsent":   {notsent: 2, mem: segment, ended: true},
		"one large segment with both": {unacked: 1, mem: finFloor, ended: true},
	} {
		for _, state := range []uint8{tcpLastAck, tcpClosing} {
			t.Run(name, func(t *testing.T) {
				k := &KernelSockets{}
				t0 := time.Unix(1000, 0)
				live := stalledSock(5000) // shows the slot's cgroup
				live.cgroup, live.notsent = slot, 0
				s := stalledSock(0)
				s.uid, s.inode, s.state, s.cgroup = 0, 0, state, slot
				s.unacked, s.notsent, s.mem = tc.unacked, tc.notsent, tc.mem
				all := []diagSock{live, s}
				k.overStalled(all, stallUID, t0)
				if got := len(k.overStalled(all, stallUID, t0.Add(peerEndedAge+time.Second))); (got == 1) != tc.ended || got > 1 {
					t.Fatalf("state %d: %d ended, want ended: %v", state, got, tc.ended)
				}
			})
		}
	}
}

// The memory bound takes from the remote that holds the most, as the number does: a site's pile
// of sockets, each smaller than a paused upload of another tenant, does not end that upload.
//
// Mutation it catches: the largest socket whatever its remote.
func TestTheMemoryBoundTakesFromTheRemoteThatHoldsTheMost(t *testing.T) {
	const small, large = 200 << 10, 400 << 10
	k := &KernelSockets{}
	t0 := time.Unix(1000, 0)
	all := stalledSocks(0, 2000)
	for i := range all {
		all[i].mem, all[i].notsent = small, notsentLowat
		all[i].remote = netip.AddrPortFrom(all[i].remote.Addr(), uint16(1000+i%100))
	}
	lone := stalledSock(9000)
	lone.remote, lone.mem, lone.notsent = netip.MustParseAddrPort("203.0.113.9:443"), large, notsentLowat
	all = append(all, lone)
	k.overStalled(all, stallUID, t0)
	ended := k.overStalled(all, stallUID, t0.Add(stalledAge))
	for _, s := range ended {
		if s.inode == lone.inode {
			t.Fatalf("the lone paused upload to another address was ended, with %d others", len(ended)-1)
		}
	}
	left := uint64(2000-len(ended))*(small+legMemory) + large + legMemory
	if left > LimitStalledMemory || left+small+legMemory <= LimitStalledMemory {
		t.Fatalf("%d bytes left after %d were ended, want just under %d", left, len(ended), LimitStalledMemory)
	}
}
