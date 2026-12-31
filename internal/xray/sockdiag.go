package xray

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/user"
	"strconv"
	"sync"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// KernelSockets is the SocketCounter of 5.5 rule 2 that asks the kernel. The count has to
// see the byte counters of each socket, which /proc/net/tcp lacks, so it takes the
// dump of NETLINK_SOCK_DIAG with the tcp_info extension. It is the only bound on the
// sockets of a silent TLS or REALITY handshake, so a manager does not start a slot
// without a counter (Options.Sockets).
//
// One value serves the manager's loop alone: Count and EndStalled are not called
// concurrently, and the mutex is only there so a test may look at it from another goroutine.
type KernelSockets struct {
	// User is the account whose sockets are counted, ctrlz-xray (both slots share it).
	User string
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	mu    sync.Mutex
	uid   uint32
	haveU bool
	first map[uint32]time.Time // inode -> when the agent first saw the socket
	// infoOK is set once a dump has shown tcp_info on a socket the count opened itself.
	infoOK bool
	// stalls holds, by the sock id with its cookie, the sockets whose data waits and since
	// when (stalled.go). Not by inode: a socket that Xray has closed has none.
	stalls map[[diagIDLen]byte]stallMark
	// slots holds the cgroups that sockets of the account were seen in, and when last.
	slots map[uint64]time.Time
	// memLimit is set by a lab test in place of LimitStalledMemory, which it cannot fill.
	memLimit uint64
}

// NewKernelSockets counts the sockets of the account that both Xray slots run as.
func NewKernelSockets() *KernelSockets { return &KernelSockets{User: sock.UserXray} }

// silentAge is how old a socket must be, as seen by the agent, to be silent: dial_hold
// (90 s) and the 10 s of the exit leg that outlives its place (5.5 rule 2).
const silentAge = 100 * time.Second

// mine says whether the socket is an exit's of the account: of the uid, not a dial to a
// loopback address (no exit), and in a state in which a process still holds it.
func (s diagSock) mine(uid uint32) bool {
	return s.uid == uid && (s.state == tcpEstablished || s.state == tcpCloseWait) && s.external()
}

// external says whether the other end is not on this host.
func (s diagSock) external() bool {
	return s.remote.IsValid() && !s.remote.Addr().Unmap().IsLoopback()
}

// closed says whether the socket is one that its process has closed and the kernel still
// keeps until the peer has taken what waits.
func (s diagSock) closed() bool {
	return s.state == tcpFinWait1 || s.state == tcpClosing || s.state == tcpLastAck
}

// peerEnded says whether the other end has ended its side: CLOSE_WAIT while the process holds the
// socket, LAST_ACK or CLOSING once it has closed it.
func (s diagSock) peerEnded() bool {
	return s.state == tcpCloseWait || s.state == tcpLastAck || s.state == tcpClosing
}

// counted says whether the silent and open tallies look at the socket. They are of
// ESTABLISHED sockets only (5.5 rule 2); the rule of stalled.go also looks at CLOSE_WAIT.
func (s diagSock) counted(uid uint32) bool { return s.mine(uid) && s.state == tcpEstablished }

// diagSock is the part of one inet_diag_msg and its tcp_info that the count reads.
type diagSock struct {
	uid, inode uint32
	state      uint8
	remote     netip.AddrPort
	// recv is tcpi_bytes_received, and known is false when the kernel sent no tcp_info
	// or one too short to hold it: such a socket is never called silent.
	recv  uint64
	known bool
	// acked, unacked and notsent are tcpi_bytes_acked, tcpi_unacked and
	// tcpi_notsent_bytes; all zero when the kernel's tcp_info ends before them, so such
	// a socket is never called stalled.
	acked            uint64
	unacked, notsent uint32
	// sent is tcpi_bytes_sent less tcpi_bytes_retrans, the offset of the last new byte that
	// went out; sentKnown is false when the kernel's tcp_info ends before them (Linux 4.19).
	sent      uint64
	sentKnown bool
	// mem is what the socket holds in memory, its send queue and its receive queue
	// (SK_MEMINFO_WMEM_QUEUED and _RMEM_ALLOC): the figure the slot's cgroup is charged.
	mem uint64
	// sndFull is true when the send queue is over two thirds of the send buffer
	// (SK_MEMINFO_SNDBUF): the kernel wakes a writer that waited only below that.
	sndFull bool
	// cgroup is the id of the cgroup the socket was made in, which it keeps after its
	// process has closed it; 0 when the kernel does not say.
	cgroup uint64
	// family and id (struct inet_diag_sockid, with the kernel's cookie) are what names
	// exactly this socket to SOCK_DESTROY.
	family uint8
	id     [diagIDLen]byte
}

// Count dumps the TCP sockets of both families and tallies those of the account.
func (k *KernelSockets) Count(ctx context.Context) (SockCounts, error) {
	uid, err := k.lookupUID()
	if err != nil {
		return SockCounts{}, err
	}
	// Only the sockets the count looks at are kept, so a host with many client sockets
	// (the listeners, the proxy and its loopback legs) does not build a large slice every
	// 5 s in the manager's loop.
	all, err := k.dump(ctx, uid, nil)
	if err != nil {
		return SockCounts{}, err
	}
	// Until tcp_info has been seen once, the count has to show it. A socket of the
	// account that carries it proves the extension (a slot that outlived the agent), and
	// then no probe is opened: the probe needs two loopback ports, which the proxy's own
	// legs compete for on a busy node (NX2-r1-2). With no such socket the count opens a
	// loopback connection of its own and dumps again, since the first slot must not start
	// on a count that cannot see the byte counters (NX-r2-5).
	if !k.infoProven() {
		if hasInfo(all) {
			k.setInfoOK()
		} else {
			probe, err := openInfoProbe(ctx)
			if err != nil {
				return SockCounts{}, err
			}
			defer probe.close()
			if all, err = k.dump(ctx, uid, probe); err != nil {
				return SockCounts{}, err
			}
			if !probe.seen {
				return SockCounts{}, errors.New("socket count: the dump carries no tcp_info for a connection of the agent's own")
			}
			k.setInfoOK()
		}
	}
	if err := requireInfo(all); err != nil {
		return SockCounts{}, err
	}
	now := k.now()
	c := k.tally(all, uid, now)
	c.Ended, c.EndErr = k.endStalled(ctx, all, uid, now)
	return c, nil
}

func (k *KernelSockets) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

// dump reads both families and keeps the sockets the count looks at, and the closed ones
// of any account that still hold data for another host, of which stalled.go picks those of
// the slots. With a probe it also notes whether the probe's own connection was shown with
// tcp_info.
func (k *KernelSockets) dump(ctx context.Context, uid uint32, probe *infoProbe) ([]diagSock, error) {
	var all []diagSock
	for _, fam := range []uint8{afInet, afInet6} {
		if err := dumpTCP(ctx, fam, func(chunk []byte) error {
			socks, perr := parseDiag(chunk, nil)
			for _, s := range socks {
				if probe != nil && probe.sees(s) {
					probe.seen = true
				}
				if !s.mine(uid) && !(s.closed() && s.external() && s.waiting()) {
					continue
				}
				all = append(all, s)
			}
			return perr
		}); err != nil {
			return nil, err
		}
	}
	return all, nil
}

func hasInfo(mine []diagSock) bool {
	for _, s := range mine {
		if s.known {
			return true
		}
	}
	return false
}

func (k *KernelSockets) setInfoOK() {
	k.mu.Lock()
	k.infoOK = true
	k.mu.Unlock()
}

func (k *KernelSockets) infoProven() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.infoOK
}

// infoProbe is a loopback TCP connection that the count opens for itself, so that the
// dump has an ESTABLISHED socket to show tcp_info on whatever else the host does.
type infoProbe struct {
	ln   net.Listener
	conn net.Conn
	port uint16
	seen bool
}

func openInfoProbe(ctx context.Context) (*infoProbe, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("socket count: tcp_info probe: %w", err)
	}
	// The connection completes against the listen backlog, with no Accept.
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", ln.Addr().String())
	if err != nil {
		ln.Close()
		return nil, fmt.Errorf("socket count: tcp_info probe: %w", err)
	}
	return &infoProbe{ln: ln, conn: c, port: uint16(ln.Addr().(*net.TCPAddr).Port)}, nil
}

func (p *infoProbe) close() {
	p.conn.Close()
	p.ln.Close()
}

// sees is true for the client side of the probe: its remote is the listener's port.
func (p *infoProbe) sees(s diagSock) bool {
	return s.known && s.state == tcpEstablished && s.remote.Port() == p.port && s.remote.Addr().IsLoopback()
}

func (k *KernelSockets) lookupUID() (uint32, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.haveU {
		return k.uid, nil
	}
	u, err := user.Lookup(k.User)
	if err != nil {
		return 0, fmt.Errorf("socket count: account %s: %w", k.User, err)
	}
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("socket count: uid of %s is not a number", k.User)
	}
	k.uid, k.haveU = uint32(n), true
	return k.uid, nil
}

// tally is the count itself, apart from the kernel so a test can feed it dumps. A socket
// is counted when it is ESTABLISHED, belongs to the uid and is not loopback (a dial to
// a local port is no exit). Open is every such socket to a remote; Silent is those with
// no byte ever received that the agent first saw at least silentAge ago. The age is the
// agent's own clock on the inode, so a restart of the agent starts it again.
func (k *KernelSockets) tally(all []diagSock, uid uint32, now time.Time) SockCounts {
	k.mu.Lock()
	defer k.mu.Unlock()
	seen := make(map[uint32]time.Time, len(k.first))
	c := SockCounts{Silent: map[string]int{}, Open: map[string]int{}}
	for _, s := range all {
		if !s.counted(uid) {
			continue
		}
		at, ok := k.first[s.inode]
		if !ok {
			at = now
		}
		seen[s.inode] = at // a socket that left the dump is forgotten here
		r := remoteKey(s.remote.Addr(), int(s.remote.Port()))
		c.Open[r]++
		if s.known && s.recv == 0 && now.Sub(at) >= silentAge {
			c.Silent[r]++
			c.AllSilent++
		}
	}
	k.first = seen
	return c
}

// ---- the netlink wire format (linux/sock_diag.h, linux/inet_diag.h, linux/tcp.h) ----
// The layouts are kept here, off the Linux file, so a test on any host can feed them.

const (
	afInet         = 2
	afInet6        = 10
	tcpEstablished = 1
	tcpFinWait1    = 4
	tcpCloseWait   = 8
	tcpLastAck     = 9
	tcpClosing     = 11
	// diagStates is what the dump asks for. CLOSE_WAIT is an exit whose peer has ended its
	// side while data may still wait for it, and the closed states are those in which the
	// kernel keeps such data after Xray has closed the socket (stalled.go).
	diagStates   = 1<<tcpEstablished | 1<<tcpCloseWait | closedStates
	closedStates = 1<<tcpFinWait1 | 1<<tcpLastAck | 1<<tcpClosing

	nlmsgError       = 2
	nlmsgDone        = 3
	sockDiagByFamily = 20
	sockDestroy      = 21 // SOCK_DESTROY

	inetDiagInfo      = 2 // INET_DIAG_INFO, the attribute that carries tcp_info
	inetDiagSKMemInfo = 7 // INET_DIAG_SKMEMINFO, the attribute that carries the socket's memory
	// inetDiagCgroupID is INET_DIAG_CGROUP_ID, which the kernel sends unasked (Linux 5.7).
	inetDiagCgroupID = 21
	// The three of its u32 values that are read, by index (linux/sock_diag.h).
	skMemRmemAlloc  = 0
	skMemSndbuf     = 3
	skMemWmemQueued = 5

	nlHdrLen   = 16
	diagMsgLen = 72 // struct inet_diag_msg
	diagIDOff  = 4  // idiag_id in it
	diagIDLen  = 48 // struct inet_diag_sockid
	// tcpiBytesReceived is the offset of tcpi_bytes_received in struct tcp_info (Linux
	// 4.1 and later), checked against x/sys's TCPInfo by the Linux test, as are the
	// other three (tcpi_notsent_bytes is of Linux 4.6).
	tcpiBytesReceived = 128
	tcpiUnacked       = 24
	tcpiBytesAcked    = 120
	tcpiNotsentBytes  = 144
	tcpiBytesSent     = 200
	tcpiBytesRetrans  = 208
)

var nativeEndian = binary.NativeEndian

// parseDiag appends the sockets of one buffer of netlink messages to out. A message of
// another type is skipped, a truncated one ends the buffer with an error, and an
// NLMSG_ERROR is an error (the kernel refused the dump).
func parseDiag(b []byte, out []diagSock) ([]diagSock, error) {
	for len(b) >= nlHdrLen {
		n := int(nativeEndian.Uint32(b[0:4]))
		typ := nativeEndian.Uint16(b[4:6])
		if n < nlHdrLen || n > len(b) {
			return out, errors.New("socket count: truncated netlink message")
		}
		body := b[nlHdrLen:n]
		switch typ {
		case nlmsgDone:
			return out, nil
		case nlmsgError:
			return out, errors.New("socket count: the kernel refused the dump")
		case sockDiagByFamily:
			s, ok := parseOne(body)
			if !ok {
				return out, errors.New("socket count: malformed inet_diag message")
			}
			out = append(out, s)
		}
		next := (n + 3) &^ 3
		if next >= len(b) {
			break
		}
		b = b[next:]
	}
	return out, nil
}

// parseOne reads one inet_diag_msg and its attributes.
func parseOne(b []byte) (diagSock, bool) {
	if len(b) < diagMsgLen {
		return diagSock{}, false
	}
	var s diagSock
	family := b[0]
	s.family = family
	copy(s.id[:], b[diagIDOff:diagIDOff+diagIDLen])
	s.state = b[1]
	port := binary.BigEndian.Uint16(b[6:8]) // idiag_dport
	switch family {
	case afInet:
		var a [4]byte
		copy(a[:], b[24:28]) // idiag_dst, first word
		s.remote = netip.AddrPortFrom(netip.AddrFrom4(a), port)
	case afInet6:
		var a [16]byte
		copy(a[:], b[24:40])
		s.remote = netip.AddrPortFrom(netip.AddrFrom16(a), port)
	default:
		return diagSock{}, false
	}
	s.uid = nativeEndian.Uint32(b[64:68])
	s.inode = nativeEndian.Uint32(b[68:72])
	for attrs := b[diagMsgLen:]; len(attrs) >= 4; {
		l := int(nativeEndian.Uint16(attrs[0:2]))
		t := nativeEndian.Uint16(attrs[2:4])
		if l < 4 || l > len(attrs) {
			return diagSock{}, false
		}
		if t == inetDiagInfo && l >= 4+tcpiBytesReceived+8 {
			s.recv = nativeEndian.Uint64(attrs[4+tcpiBytesReceived:])
			s.known = true
		}
		if t == inetDiagInfo && l >= 4+tcpiNotsentBytes+4 {
			info := attrs[4:l]
			s.unacked = nativeEndian.Uint32(info[tcpiUnacked:])
			s.acked = nativeEndian.Uint64(info[tcpiBytesAcked:])
			s.notsent = nativeEndian.Uint32(info[tcpiNotsentBytes:])
		}
		if t == inetDiagInfo && l >= 4+tcpiBytesRetrans+8 {
			info := attrs[4:l]
			s.sent = nativeEndian.Uint64(info[tcpiBytesSent:]) - nativeEndian.Uint64(info[tcpiBytesRetrans:])
			s.sentKnown = true
		}
		if t == inetDiagSKMemInfo && l >= 4+4*(skMemWmemQueued+1) {
			v := attrs[4:l]
			queued, sndbuf := uint64(nativeEndian.Uint32(v[4*skMemWmemQueued:])), uint64(nativeEndian.Uint32(v[4*skMemSndbuf:]))
			s.mem = uint64(nativeEndian.Uint32(v[4*skMemRmemAlloc:])) + queued
			s.sndFull = sndbuf > 0 && 3*queued > 2*sndbuf
		}
		if t == inetDiagCgroupID && l >= 4+8 {
			s.cgroup = nativeEndian.Uint64(attrs[4:])
		}
		next := (l + 3) &^ 3
		if next >= len(attrs) {
			break
		}
		attrs = attrs[next:]
	}
	return s, true
}

// diagRequest is the dump request for the sockets of one family in the states of
// diagStates, with the tcp_info and memory extensions: nlmsghdr, then struct
// inet_diag_req_v2 with an empty socket id.
func diagRequest(family uint8, seq uint32) []byte {
	const total = nlHdrLen + 56
	b := make([]byte, total)
	nativeEndian.PutUint32(b[0:], total)
	nativeEndian.PutUint16(b[4:], sockDiagByFamily)
	nativeEndian.PutUint16(b[6:], 0x1|0x300) // NLM_F_REQUEST | NLM_F_DUMP
	nativeEndian.PutUint32(b[8:], seq)
	r := b[nlHdrLen:]
	r[0] = family
	r[1] = 6                                              // IPPROTO_TCP
	r[2] = 1<<(inetDiagInfo-1) | 1<<(inetDiagSKMemInfo-1) // idiag_ext: tcp_info and the memory
	nativeEndian.PutUint32(r[4:], diagStates)             // idiag_states
	return b
}

// destroyRequest asks the kernel to abort one socket of a dump: nlmsghdr, then struct
// inet_diag_req_v2 with the socket's own id. The kernel compares the cookie in it, so a
// pair of ports that was used again is not hit.
func destroyRequest(s diagSock, seq uint32) []byte {
	const total = nlHdrLen + 56
	b := make([]byte, total)
	nativeEndian.PutUint32(b[0:], total)
	nativeEndian.PutUint16(b[4:], sockDestroy)
	nativeEndian.PutUint16(b[6:], 0x1|0x4) // NLM_F_REQUEST | NLM_F_ACK
	nativeEndian.PutUint32(b[8:], seq)
	r := b[nlHdrLen:]
	r[0] = s.family
	r[1] = 6 // IPPROTO_TCP
	nativeEndian.PutUint32(r[4:], diagStates)
	copy(r[8:], s.id[:])
	return b
}

// ackErrno reads the kernel's answer to one request: an NLMSG_ERROR that carries the
// request's seq and a negated errno, 0 when it was done.
func ackErrno(b []byte, seq uint32) (errno int, ok bool) {
	if len(b) < nlHdrLen+4 || nativeEndian.Uint16(b[4:6]) != nlmsgError || nativeEndian.Uint32(b[8:12]) != seq {
		return 0, false
	}
	return -int(int32(nativeEndian.Uint32(b[nlHdrLen:]))), true
}

// requireInfo fails a dump whose sockets of the account carry no tcp_info at all. That
// means the kernel did not honour the extension (a wrong idiag_ext, a seccomp or kernel
// difference), so every socket would read as not silent and the silent bounds would be
// off for good with no alert. As an error it counts as a failed count, and a count that
// keeps failing is treated as a missing one (stuck.go).
func requireInfo(mine []diagSock) error {
	for _, s := range mine {
		if s.known {
			return nil
		}
	}
	if len(mine) > 0 {
		return errors.New("socket count: the dump carries no tcp_info")
	}
	return nil
}
