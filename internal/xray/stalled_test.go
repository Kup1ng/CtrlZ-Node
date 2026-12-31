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
