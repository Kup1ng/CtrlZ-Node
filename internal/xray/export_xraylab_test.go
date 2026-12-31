//go:build ctrlz_xraylab && linux

package xray

import "context"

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
