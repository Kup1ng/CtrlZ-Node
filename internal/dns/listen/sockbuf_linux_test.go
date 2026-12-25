package listen

import (
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The real socket option on the real kernel: a Plain DNS socket has the size asked
// for, or all of net.core.rmem_max when that is less, and so does a QUIC socket,
// which quic-go sizes itself. A socket left alone has half of rmem_default in
// these units. Catches the mutant n5-udp-socket-keeps-the-default-buffer.
func TestKernelGivesTheUDPSocketsTheirBuffer(t *testing.T) {
	b, err := os.ReadFile("/proc/sys/net/core/rmem_max")
	if err != nil {
		t.Skip("rmem_max is not readable in this network namespace")
	}
	ceiling, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	want := min(ceiling, UDPReadBuffer)
	plain := -1
	f := newFixture(t, withTransports(UDP, DoH3), func(f *fixture) {
		f.cfg.grantedBuffer = func(c *net.UDPConn) (int, bool) {
			got, known := grantedReadBuffer(c)
			if known {
				plain = got
			}
			return got, known
		}
	})
	if plain != want {
		t.Errorf("plain UDP socket: %d, want %d", plain, want)
	}
	// Under root quic-go passes rmem_max with SO_RCVBUFFORCE, so at least.
	if got, known := grantedReadBuffer(f.srv.doh3.udp); !known || got < want {
		t.Errorf("QUIC socket: %d (known %v), want at least %d", got, known, want)
	}
}
