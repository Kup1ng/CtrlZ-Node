package listen

import "net"

// UDPReadBuffer is the receive buffer asked for on a Plain DNS socket (p4-nodes 7.4).
// Without it a socket keeps net.core.rmem_default (about 212 KB), and a burst
// is dropped by the kernel before the node reads it.
//
// The figure is what quic-go asks for on the DoQ and DoH3 sockets, so one number
// holds for every UDP socket of the node. It stays under the net.core.rmem_max the
// package ships (7,500,000), which matters because SO_RCVBUF is capped by it and
// the unit holds no CAP_NET_ADMIN to pass it. It is a ceiling and not memory set
// aside: Linux doubles it for its own bookkeeping, so the two Plain sockets (DNS_IP
// and FREE_IP) can hold 28 MiB between them, and only while datagrams wait.
const UDPReadBuffer = 7 << 20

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
