package xray

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// diagMsg builds one SOCK_DIAG_BY_FAMILY reply the way the kernel lays it out, with a
// tcp_info attribute holding bytes_received when recv is not nil.
func diagMsg(family uint8, state uint8, dst netip.Addr, dport uint16, uid, inode uint32, recv *uint64) []byte {
	body := make([]byte, diagMsgLen)
	body[0], body[1] = family, state
	body[6], body[7] = byte(dport>>8), byte(dport)
	a := dst.As16()
	if family == afInet {
		a4 := dst.As4()
		copy(body[24:28], a4[:])
	} else {
		copy(body[24:40], a[:])
	}
	nativeEndian.PutUint32(body[64:], uid)
	nativeEndian.PutUint32(body[68:], inode)
	if recv != nil {
		// A meminfo attribute first, so the walk has to skip an attribute it ignores.
		mem := make([]byte, 4+16)
		nativeEndian.PutUint16(mem[0:], uint16(len(mem)))
		nativeEndian.PutUint16(mem[2:], 1)
		info := make([]byte, 4+tcpiBytesReceived+8+16)
		nativeEndian.PutUint16(info[0:], uint16(len(info)))
		nativeEndian.PutUint16(info[2:], inetDiagInfo)
		nativeEndian.PutUint64(info[4+tcpiBytesReceived:], *recv)
		body = append(append(body, mem...), info...)
	}
	h := make([]byte, nlHdrLen)
	nativeEndian.PutUint32(h[0:], uint32(nlHdrLen+len(body)))
	nativeEndian.PutUint16(h[4:], sockDiagByFamily)
	m := append(h, body...)
	for len(m)%4 != 0 {
		m = append(m, 0)
	}
	return m
}

func done() []byte {
	h := make([]byte, nlHdrLen)
	nativeEndian.PutUint32(h[0:], nlHdrLen)
	nativeEndian.PutUint16(h[4:], nlmsgDone)
	return h
}

func u64(v uint64) *uint64 { return &v }

// The parser reads both families, skips attributes it does not know, never calls a socket
// silent that has no tcp_info, and refuses a truncated or refused dump.
func TestParseDiagReadsBothFamiliesAndTheByteCounter(t *testing.T) {
	v6 := netip.MustParseAddr("2001:db8::7")
	buf := append(diagMsg(afInet, tcpEstablished, netip.MustParseAddr("198.51.100.7"), 443, 1005, 11, u64(0)),
		diagMsg(afInet6, tcpEstablished, v6, 8443, 1005, 12, u64(5))...)
	buf = append(buf, diagMsg(afInet, tcpEstablished, netip.MustParseAddr("198.51.100.8"), 443, 1005, 13, nil)...)
	buf = append(buf, done()...)
	got, err := parseDiag(buf, nil)
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %+v", err, got)
	}
	if got[0].remote.String() != "198.51.100.7:443" || !got[0].known || got[0].recv != 0 || got[0].uid != 1005 || got[0].inode != 11 {
		t.Errorf("v4: %+v", got[0])
	}
	if got[1].remote != netip.AddrPortFrom(v6, 8443) || got[1].recv != 5 {
		t.Errorf("v6: %+v", got[1])
	}
	if got[2].known {
		t.Errorf("no tcp_info must not read as a known zero: %+v", got[2])
	}
	if _, err := parseDiag(buf[:20], nil); err == nil {
		t.Error("a truncated message was accepted")
	}
	e := make([]byte, nlHdrLen+4)
	nativeEndian.PutUint32(e, uint32(len(e)))
	nativeEndian.PutUint16(e[4:], nlmsgError)
	if _, err := parseDiag(e, nil); err == nil {
		t.Error("an NLMSG_ERROR was accepted")
	}
}

// The request asks for TCP of one family, ESTABLISHED and CLOSE_WAIT, with the tcp_info and memory extensions.
func TestDiagRequestShape(t *testing.T) {
	b := diagRequest(afInet6, 7)
	if len(b) != nlHdrLen+56 || int(nativeEndian.Uint32(b)) != len(b) || nativeEndian.Uint16(b[4:]) != sockDiagByFamily {
		t.Fatalf("header: % x", b[:nlHdrLen])
	}
	r := b[nlHdrLen:]
	if r[0] != afInet6 || r[1] != 6 || r[2] != 2|64 || nativeEndian.Uint32(r[4:]) != 1<<1|1<<4|1<<8|1<<9|1<<11 {
		t.Fatalf("body: % x", r[:8])
	}
}

// The tally keeps to the uid, ESTABLISHED, not loopback; a socket is silent only with
// no byte ever received and after silentAge on the agent's clock; the clock forgets a
// socket that left the dump.
func TestKernelSocketsTally(t *testing.T) {
	k := NewKernelSockets()
	s := func(addr string, port uint16, uid, inode uint32, recv uint64, known bool) diagSock {
		return diagSock{uid: uid, inode: inode, state: tcpEstablished, remote: netip.AddrPortFrom(netip.MustParseAddr(addr), port), recv: recv, known: known}
	}
	t0 := time.Unix(1_000_000, 0)
	dump := []diagSock{
		s("198.51.100.7", 443, 1005, 1, 0, true),
		s("198.51.100.7", 443, 1005, 2, 9, true),                                                          // received: open, never silent
		s("198.51.100.7", 443, 1005, 3, 0, false),                                                         // no tcp_info: open only
		s("198.51.100.7", 443, 1006, 4, 0, true),                                                          // another uid
		s("127.0.0.1", 443, 1005, 5, 0, true),                                                             // loopback
		s("::ffff:127.0.0.1", 443, 1005, 6, 0, true),                                                      // mapped loopback
		{uid: 1005, inode: 7, state: 8, remote: netip.MustParseAddrPort("198.51.100.7:443"), known: true}, // CLOSE_WAIT
	}
	c := k.tally(dump, 1005, t0)
	if c.Open["198.51.100.7:443"] != 3 || c.AllSilent != 0 || len(c.Silent) != 0 {
		t.Fatalf("first sight: %+v", c)
	}
	c = k.tally(dump, 1005, t0.Add(silentAge-time.Second))
	if c.AllSilent != 0 {
		t.Fatalf("too young: %+v", c)
	}
	c = k.tally(dump, 1005, t0.Add(silentAge))
	if c.AllSilent != 1 || c.Silent["198.51.100.7:443"] != 1 || c.Open["198.51.100.7:443"] != 3 {
		t.Fatalf("aged: %+v", c)
	}
	// Gone from one dump, a socket starts its age again if its inode is seen later.
	k.tally(nil, 1005, t0.Add(silentAge+time.Second))
	c = k.tally(dump, 1005, t0.Add(silentAge+2*time.Second))
	if c.AllSilent != 0 {
		t.Fatalf("the age survived a dump without the socket: %+v", c)
	}
}

// A counter of an account that does not exist fails the count and says so.
func TestKernelSocketsUnknownAccountFails(t *testing.T) {
	k := &KernelSockets{User: "no-such-account-ctrlz"}
	if _, err := k.Count(context.Background()); err == nil {
		t.Fatal("the count ran for an account that is not there")
	}
}

// A dump whose sockets of the account carry no tcp_info is an error, not a count of zero
// silent sockets (NX-r1-5); one socket with the info, or no socket at all, is fine.
func TestKernelSocketsDumpWithoutTcpInfoFails(t *testing.T) {
	mk := func(known bool) diagSock {
		return diagSock{uid: 1005, state: tcpEstablished, remote: netip.MustParseAddrPort("198.51.100.7:443"), known: known}
	}
	if err := requireInfo([]diagSock{mk(false), mk(false)}); err == nil {
		t.Error("a dump with no tcp_info passed")
	}
	if err := requireInfo([]diagSock{mk(false), mk(true)}); err != nil {
		t.Errorf("one socket with tcp_info: %v", err)
	}
	if err := requireInfo(nil); err != nil {
		t.Errorf("no socket of the account: %v", err)
	}
}

// counted is what Count keeps of a dump (NX-r1-6): only the account's established,
// non-loopback sockets, so the rest of the host is never held.
func TestKernelSocketsCountedFilter(t *testing.T) {
	base := diagSock{uid: 1005, state: tcpEstablished, remote: netip.MustParseAddrPort("198.51.100.7:443")}
	if !base.counted(1005) {
		t.Fatal("a socket of the account is not counted")
	}
	other := base
	other.uid = 1
	lo := base
	lo.remote = netip.MustParseAddrPort("127.0.0.1:1080")
	lo6 := base
	lo6.remote = netip.MustParseAddrPort("[::ffff:127.0.0.1]:1080")
	closing := base
	closing.state = 8
	for name, s := range map[string]diagSock{"other uid": other, "loopback": lo, "mapped loopback": lo6, "not established": closing, "no remote": {uid: 1005, state: tcpEstablished}} {
		if s.counted(1005) {
			t.Errorf("%s was counted", name)
		}
	}
}

// The probe is seen only on its own client socket: ESTABLISHED, loopback, remote port
// the listener's, with tcp_info. A socket without the info does not prove the extension.
func TestInfoProbeSeesOnlyItsOwnSocketWithInfo(t *testing.T) {
	p := &infoProbe{port: 40000}
	mk := func(addr string, port uint16, state uint8, known bool) diagSock {
		return diagSock{state: state, remote: netip.AddrPortFrom(netip.MustParseAddr(addr), port), known: known}
	}
	if !p.sees(mk("127.0.0.1", 40000, tcpEstablished, true)) {
		t.Error("the probe's own socket is not seen")
	}
	for name, s := range map[string]diagSock{
		"no tcp_info":  mk("127.0.0.1", 40000, tcpEstablished, false),
		"other port":   mk("127.0.0.1", 40001, tcpEstablished, true),
		"not loopback": mk("198.51.100.7", 40000, tcpEstablished, true),
		"not estab":    mk("127.0.0.1", 40000, 8, true),
	} {
		if p.sees(s) {
			t.Errorf("%s was taken for the probe", name)
		}
	}
}

// The probe opens a real loopback connection and closes it again.
func TestOpenInfoProbe(t *testing.T) {
	p, err := openInfoProbe(context.Background())
	if err != nil {
		t.Skipf("no loopback here: %v", err)
	}
	defer p.close()
	if p.port == 0 {
		t.Fatal("no port")
	}
}
