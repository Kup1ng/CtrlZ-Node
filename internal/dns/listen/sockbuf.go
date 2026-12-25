package listen

import "net"

// UDPReadBuffer is the receive buffer asked for on a Plain DNS socket (p4-nodes 7.5).
// Without it a socket keeps net.core.rmem_default (about 212 KB), and a burst
// is dropped by the kernel before the node reads it.
//
// The size is a trade. Every client of a socket waits in this one queue, and the limits
// by source are applied after the read, so a flood that arrives faster than the node
// reads keeps it full and each answer then comes later by a whole queue. 2 MiB hold about
// 5,500 small datagrams (Linux doubles the figure and charges about 768 bytes for each):
// more than the bursts seen (600, Plan.md D114), and less than half a second at the
// slowest read rate expected of a two-core node, 12,000 a second, where the 7 MiB
// that quic-go asks for would take 1.6 s, past a stub's first timeout. T-374 measures it.
//
// SO_RCVBUF is capped by net.core.rmem_max, which the package sets above this, and the
// unit holds no CAP_NET_ADMIN to pass it. It is a ceiling and not memory set aside: the two
// Plain sockets (DNS_IP and FREE_IP) hold at most 8 MiB, only while datagrams wait.
const UDPReadBuffer = 2 << 20

// askReadBuffer asks for UDPReadBuffer on a Plain DNS socket and reports to the
// Observer a socket that got less. A small buffer loses datagrams in a burst and
// still serves, so neither a refusal nor a short answer fails the start.
func (c *core) askReadBuffer(conn *net.UDPConn) {
	ask, granted := c.cfg.askBuffer, c.cfg.grantedBuffer
	if ask == nil {
		ask = (*net.UDPConn).SetReadBuffer
	}
	if granted == nil {
		granted = grantedReadBuffer
	}
	// The error is not looked at: what counts is the size the socket has now, and a
	// refused request shows there.
	_ = ask(conn, UDPReadBuffer)
	if got, known := granted(conn); known && got < UDPReadBuffer && c.cfg.Observer.ShortBuffer != nil {
		c.cfg.Observer.ShortBuffer(c.t, got, UDPReadBuffer)
	}
}
