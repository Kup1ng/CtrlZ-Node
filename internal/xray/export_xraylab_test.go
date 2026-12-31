//go:build ctrlz_xraylab && linux

package xray

import (
	"context"
	"os"
	"time"
)

// LabLegMemory is what the rule counts for the SOCKS leg behind an exit socket.
const LabLegMemory = legMemory

// LabDirectRcvBuf is what `direct` asks as the receive buffer of the socket it dials.
const LabDirectRcvBuf = directRcvBuf

// LabSock is one socket of the kernel's dump, for stalled_xraylab_test.go.
type LabSock struct{ s diagSock }

// InFlight is true when the kernel has sent data of the socket that the peer has not acknowledged.
func (l LabSock) InFlight() bool { return l.s.unacked > 0 }

// LabWaitingTo lists the established sockets to the remote port that the rule of stalled.go reads as
// holding data that waits.
func LabWaitingTo(ctx context.Context, port uint16) ([]LabSock, error) {
	var out []LabSock
	for _, fam := range []uint8{afInet, afInet6} {
		if err := dumpTCP(ctx, fam, func(b []byte) error {
			socks, err := parseDiag(b, nil)
			for _, s := range socks {
				if s.state == tcpEstablished && s.remote.Port() == port && s.waiting() {
					out = append(out, LabSock{s})
				}
			}
			return err
		}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// LabEnd ends them as the agent does.
func LabEnd(ctx context.Context, socks []LabSock) (int, error) {
	var ds []diagSock
	for _, l := range socks {
		ds = append(ds, l.s)
	}
	return endTCP(ctx, ds)
}

// Acked is how many bytes of the socket its peer has acknowledged.
func (l LabSock) Acked() uint64 { return l.s.acked }

// Mem is what the socket holds in memory, as the dump says.
func (l LabSock) Mem() uint64 { return l.s.mem }

// PeerEnded is true for a socket whose peer has ended its side, closed by Xray or not.
func (l LabSock) PeerEnded() bool { return l.s.peerEnded() }

// WriteBlocked is true when the rule reads that a write to the socket can be waiting, so the
// leg behind it counts.
func (l LabSock) WriteBlocked() bool { return l.s.writeBlocked() }

// Waits is true when the rule reads that the socket holds data that waits.
func (l LabSock) Waits() bool { return l.s.waiting() }

// LabClosedTo lists the sockets to the remote port that are in LAST_ACK, whatever the rule
// reads in them, with what the kernel counts as outstanding on each.
func LabClosedTo(ctx context.Context, port uint16) ([]LabSock, error) {
	var out []LabSock
	for _, fam := range []uint8{afInet, afInet6} {
		if err := dumpTCP(ctx, fam, func(b []byte) error {
			socks, err := parseDiag(b, nil)
			for _, s := range socks {
				if s.remote.Port() == port && s.state == tcpLastAck {
					out = append(out, LabSock{s})
				}
			}
			return err
		}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Outstanding is tcpi_unacked and tcpi_notsent_bytes of the socket.
func (l LabSock) Outstanding() (unacked, notsent uint32) { return l.s.unacked, l.s.notsent }

// LabStalls runs the rule of stalled.go on the sockets to the remote port, one look for each age:
// each is a dump of its own, a second of real time after the one before, with the age added to a
// fixed time in place of the clock. It returns what the rule ends at the last look. Only the port's
// sockets are judged, so nothing else on the host is ended. memLimit 0 is the agent's.
func LabStalls(ctx context.Context, port uint16, memLimit uint64, ages ...time.Duration) ([]LabSock, error) {
	k := &KernelSockets{memLimit: memLimit}
	t0 := time.Unix(1000, 0)
	var out []LabSock
	for i, age := range ages {
		if i > 0 {
			time.Sleep(time.Second)
		}
		var all []diagSock
		for _, fam := range []uint8{afInet, afInet6} {
			if err := dumpTCP(ctx, fam, func(b []byte) error {
				socks, err := parseDiag(b, nil)
				for _, s := range socks {
					if s.remote.Port() == port {
						all = append(all, s)
					}
				}
				return err
			}); err != nil {
				return nil, err
			}
		}
		out = out[:0]
		for _, s := range k.overStalled(all, uint32(os.Getuid()), t0.Add(age)) {
			out = append(out, LabSock{s})
		}
	}
	return out, nil
}

// LabHolding lists the sockets to the remote port that hold data for a peer that has not taken
// it, in any state in which a socket, closed or not, can still hold it.
func LabHolding(ctx context.Context, port uint16) ([]LabSock, error) {
	var out []LabSock
	for _, fam := range []uint8{afInet, afInet6} {
		if err := dumpTCP(ctx, fam, func(b []byte) error {
			socks, err := parseDiag(b, nil)
			for _, s := range socks {
				if s.remote.Port() == port && s.waiting() {
					out = append(out, LabSock{s})
				}
			}
			return err
		}); err != nil {
			return nil, err
		}
	}
	return out, nil
}
