//go:build ctrlz_xraylab && linux

package xray_test

// An upload to a peer that stops reading or stops acknowledging (p4b-proxy 5.5 and 15.15, lane
// PROXYPLACES), against the real Xray: it reads the SOCKS leg and writes the exit in one loop, so neither
// the reset nor the FIN of ctrlz-proxy is seen while that loop stands in the write, and the exit's socket
// stays. That is why the agent counts such sockets and ends some over a limit (internal/xray/stalled.go).
// The ending, and the packet filter of the second peer, need CAP_NET_ADMIN: the job has to run this under
// sudo, with the lab's environment kept.

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/Kup1ng/CtrlZ-Node/internal/xray"
	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

// legOutlives is how long after the leg's end the exit's socket is still looked for: past the 10 s of
// downlinkOnly, which is what a leg that Xray did read would have had.
const legOutlives = 15 * time.Second

// deafSite reads one byte of each connection, answers one and reads no more.
func deafSite(t *testing.T, addr string) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	held := make(chan net.Conn, 16)
	t.Cleanup(func() {
		ln.Close()
		for {
			select {
			case c := <-held:
				c.Close()
			default:
				return
			}
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			held <- c
			if _, err := io.ReadFull(c, make([]byte, 1)); err == nil {
				_, _ = c.Write([]byte("y"))
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort()
}

// uploadAndLeave does what a client and ctrlz-proxy do: one byte, its answer, an upload until it blocks,
// and the end of the SOCKS leg. answered, when given, runs before the upload.
func uploadAndLeave(t *testing.T, socks, host string, port uint16, reset bool, answered func(net.Conn)) {
	t.Helper()
	c, err := xraylab.Connect(socks, host, port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		t.Fatalf("no answer from the site: %v", err)
	}
	if answered != nil {
		answered(c)
	}
	_ = c.SetWriteDeadline(time.Now().Add(3 * time.Second))
	chunk := make([]byte, 64<<10)
	for {
		if _, err := c.Write(chunk); err != nil {
			break
		}
	}
	if reset {
		if err := c.(*net.TCPConn).SetLinger(0); err != nil {
			t.Fatal(err)
		}
	}
}

// drainingSite answers one byte on each connection's first and then reads all it is sent. With
// endsAfter above 0 it ends its own side that long after the answer and reads no more.
func drainingSite(t *testing.T, addr string, endsAfter time.Duration) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	held := make(chan net.Conn, 16)
	t.Cleanup(func() {
		ln.Close()
		for {
			select {
			case c := <-held:
				c.Close()
			default:
				return
			}
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			held <- c
			go func() {
				if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
					return
				}
				_, _ = c.Write([]byte("y"))
				if endsAfter > 0 {
					time.Sleep(endsAfter)
					_ = c.(*net.TCPConn).CloseWrite()
					return
				}
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort()
}

// steadyUpload is another tenant's upload to a site that takes it, about 3 MB a second, until
// the test ends.
func steadyUpload(t *testing.T, socks, host string, port uint16) {
	t.Helper()
	c, err := xraylab.Connect(socks, host, port)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		c.Close()
	})
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	go func() {
		chunk := make([]byte, 64<<10)
		for {
			select {
			case <-done:
				return
			case <-time.After(20 * time.Millisecond):
			}
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	}()
}

// drippingSite answers one byte, then reads all it is sent until slow is set, and from then on
// 64 KiB every half second: it takes well over 64 KiB in each age and never all that waits.
func drippingSite(t *testing.T, addr string, slow *atomic.Bool) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	held := make(chan net.Conn, 16)
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		ln.Close()
		for {
			select {
			case c := <-held:
				c.Close()
			default:
				return
			}
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			held <- c
			go func() {
				if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
					return
				}
				_, _ = c.Write([]byte("y"))
				chunk := make([]byte, 64<<10)
				for {
					if _, err := io.ReadFull(c, chunk); err != nil {
						return
					}
					if !slow.Load() {
						continue
					}
					select {
					case <-done:
						return
					case <-time.After(500 * time.Millisecond):
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort()
}

// stopAcking drops at the input hook what the site sends from now on, its acknowledgements with it, until
// the test ends. At the input, since a segment that a filter drops on its way out is never in flight to its
// sender.
func stopAcking(t *testing.T, site netip.AddrPort) {
	t.Helper()
	const table = "ctrlz_xraylab_noack"
	nft(t, fmt.Sprintf(`table inet %s {
	chain acks {
		type filter hook input priority 0; policy accept;
		ip saddr %s tcp sport %d drop
	}
}
`, table, site.Addr(), site.Port()), "-f", "-")
	t.Cleanup(func() { nft(t, "", "delete", "table", "inet", table) })
}

// dropPureAcks drops at the input hook the bare acknowledgements of the site, until the test ends:
// its data and its FIN arrive, and nothing that it takes is ever acknowledged, whenever the other
// end sends it.
func dropPureAcks(t *testing.T, site netip.AddrPort) {
	t.Helper()
	const table = "ctrlz_xraylab_pureack"
	nft(t, fmt.Sprintf(`table inet %s {
	chain acks {
		type filter hook input priority 0; policy accept;
		ip saddr %s tcp sport %d tcp flags & (fin | syn | rst | psh | ack) == ack drop
	}
}
`, table, site.Addr(), site.Port()), "-f", "-")
	t.Cleanup(func() { nft(t, "", "delete", "table", "inet", table) })
}

// waitingTo is the sockets to the port whose data waits, with some of it in flight or with none, as
// asked. The split keeps a probe that happens to be on its way through an exit out of the closed windows.
func waitingTo(t *testing.T, port uint16, inFlight bool) []xray.LabSock {
	t.Helper()
	all, err := xray.LabWaitingTo(context.Background(), port)
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(all, func(s xray.LabSock) bool { return s.InFlight() != inFlight })
}

// xrayEndOf is a descriptor of Xray's end of the SOCKS connection from client to the inbound,
// taken from the process itself (pidfd_getfd). So the socket is read after a reset too, when it is
// in no dump. With the zero value as inbound it is Xray's socket to the peer client, whatever
// its own port.
func xrayEndOf(t *testing.T, pids []int, inbound, client netip.AddrPort) int {
	t.Helper()
	at := func(sa unix.Sockaddr, err error) netip.AddrPort {
		if a, ok := sa.(*unix.SockaddrInet4); err == nil && ok {
			return netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port))
		}
		return netip.AddrPort{}
	}
	for _, pid := range pids {
		if pid == 0 {
			continue
		}
		pidfd, err := unix.PidfdOpen(pid, 0)
		if err != nil {
			t.Fatalf("pidfd of Xray: %v", err)
		}
		defer unix.Close(pidfd)
		dir := fmt.Sprintf("/proc/%d/fd", pid)
		fds, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range fds {
			link, err := os.Readlink(dir + "/" + e.Name())
			n, bad := strconv.Atoi(e.Name())
			if err != nil || bad != nil || !strings.HasPrefix(link, "socket:") {
				continue
			}
			fd, err := unix.PidfdGetfd(pidfd, n, 0)
			if err != nil {
				continue // closed since the listing
			}
			if (inbound == netip.AddrPort{} || at(unix.Getsockname(fd)) == inbound) && at(unix.Getpeername(fd)) == client {
				t.Cleanup(func() { _ = unix.Close(fd) })
				return fd
			}
			_ = unix.Close(fd)
		}
	}
	t.Fatalf("Xray holds no socket of the connection from %v to %v", client, inbound)
	return -1
}

// received is what the socket holds of received data, and its receive buffer (SO_MEMINFO).
func received(t *testing.T, fd int) (held, buffer int) {
	t.Helper()
	var v [9]uint32
	n := uint32(unsafe.Sizeof(v))
	if _, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.SOL_SOCKET, unix.SO_MEMINFO,
		uintptr(unsafe.Pointer(&v[0])), uintptr(unsafe.Pointer(&n)), 0); errno != 0 {
		t.Fatalf("SO_MEMINFO: %v", errno)
	}
	return int(v[0]), int(v[1])
}

// The leg that Xray keeps behind a stalled upload holds what waits in it in the slot's memory,
// after ctrlz-proxy's reset too, and no dump shows it then. So its receive buffer has to be the one
// the inbound sets, on the real Xray: it is what the rule of stalled.go counts for a leg. The
// site is fast first, so that the kernel would have grown the buffer, then takes a drip.
//
// Mutations it catches: the inbound's sockopt left out, or one that this Xray does not apply to a
// TCP listener.
func labTheLegIsBounded(t *testing.T, lab *xraylab.Lab, direct string, public netip.Addr) {
	var slow atomic.Bool
	site := drippingSite(t, netip.AddrPortFrom(public, 0).String(), &slow)
	c, err := xraylab.Connect(direct, public.String(), site.Port())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		t.Fatalf("no answer from the site: %v", err)
	}
	leg := xrayEndOf(t, []int{lab.Sup.PID("a"), lab.Sup.PID("b")},
		netip.MustParseAddrPort(direct), c.LocalAddr().(*net.TCPAddr).AddrPort())
	chunk := make([]byte, 64<<10)
	for range 256 {
		if _, err := c.Write(chunk); err != nil {
			t.Fatalf("the warm-up: %v", err)
		}
	}
	slow.Store(true)
	_ = c.SetWriteDeadline(time.Now().Add(3 * time.Second))
	for {
		if _, err := c.Write(chunk); err != nil {
			break
		}
	}
	held, buffer := received(t, leg)
	if held < 32<<10 {
		t.Fatalf("the leg holds %d bytes while the upload stands: the case proves nothing", held)
	}
	if buffer != xray.LabLegMemory {
		t.Errorf("the leg's receive buffer is %d, want %d", buffer, xray.LabLegMemory)
	}
	if err := c.(*net.TCPConn).SetLinger(0); err != nil {
		t.Fatal(err)
	}
	c.Close()
	lab.Eventually("the leg is reset", func() bool {
		ti, err := unix.GetsockoptTCPInfo(leg, unix.IPPROTO_TCP, unix.TCP_INFO)
		return err == nil && ti.State == unix.BPF_TCP_CLOSE
	})
	after, _ := received(t, leg)
	t.Logf("the leg held %d bytes before its reset and holds %d after it", held, after)
	// One segment of loopback over the buffer is what the kernel lets in.
	if after > xray.LabLegMemory+128<<10 || held > xray.LabLegMemory+128<<10 {
		t.Errorf("the leg held %d bytes and holds %d, want at most about %d", held, after, xray.LabLegMemory)
	}
}

// labTheDirectSocketIsBounded reads the socket that `direct` dialled to a site. A site that leaves
// out a byte fills it with what Xray cannot read, so its buffer has to be the one the outbound
// asks, and it has to be set before the connect: the window scale of the SYN is chosen from it,
// and one set after would leave the scale of tcp_rmem's maximum, 7 on this kernel's defaults.
//
// Mutations it catches: the outbound's sockopt left out, or one that this Xray does not apply to
// a socket it dials, or applies after the connect.
func labTheDirectSocketIsBounded(t *testing.T, lab *xraylab.Lab, direct string, public netip.Addr) {
	site := drainingSite(t, netip.AddrPortFrom(public, 0).String(), 0)
	c, err := xraylab.Connect(direct, public.String(), site.Port())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		t.Fatalf("no answer from the site: %v", err)
	}
	fd := xrayEndOf(t, []int{lab.Sup.PID("a"), lab.Sup.PID("b")}, netip.AddrPort{}, site)
	// The kernel caps what is asked at rmem_max (the node's sysctl file sets 7.5 MB, a runner
	// may not) and then doubles it.
	text, err := os.ReadFile("/proc/sys/net/core/rmem_max")
	if err != nil {
		t.Fatal(err)
	}
	limit, err := strconv.Atoi(strings.TrimSpace(string(text)))
	if err != nil {
		t.Fatal(err)
	}
	want := 2 * min(xray.LabDirectRcvBuf, limit)
	if _, buffer := received(t, fd); buffer != want {
		t.Errorf("the receive buffer of direct's socket is %d, want %d", buffer, want)
	}
	// The first 8 bytes of struct tcp_info: the seventh holds the two window scales, ours in
	// its high half. golang.org/x/sys does not name the field.
	var info [8]byte
	n := uint32(len(info))
	if _, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.IPPROTO_TCP, unix.TCP_INFO,
		uintptr(unsafe.Pointer(&info[0])), uintptr(unsafe.Pointer(&n)), 0); errno != 0 {
		t.Fatalf("TCP_INFO: %v", errno)
	}
	// A window of at most the whole buffer of 512 KiB needs a scale of 4 at the most.
	if scale := info[6] >> 4; scale > 4 {
		t.Errorf("direct's socket offered a window scale of %d, want at most 4: the buffer was set after the connect", scale)
	}
}

// Mutations: the fields of a closed window or of data in flight read wrong; the request not naming the
// socket. The first assertion pins what Xray does today: should a bump end such a leg by itself, the rule
// can go.
func TestLabAnUploadThatStalledOutlivesItsLegAndIsEnded(t *testing.T) {
	public, _ := xraylab.PublicAddrs(t)
	if os.Geteuid() != 0 {
		t.Skip("SOCK_DESTROY and the packet filter need CAP_NET_ADMIN")
	}
	lab := xraylab.New(t, nil)
	exit := xraylab.NewExit(t, "stalled")
	direct, control := directUp(lab, exit)

	for _, tc := range []struct {
		name  string
		reset bool
		// direct is the `direct` inbound, where Xray splices the download; else a location's exit.
		direct bool
		// noAck is the site that drops its acknowledgements in place of closing its window.
		noAck bool
	}{
		{name: "direct reset", reset: true, direct: true},
		{name: "direct fin", direct: true},
		{name: "exit reset", reset: true},
		{name: "exit fin"},
		{name: "direct reset, no acknowledgements", reset: true, direct: true, noAck: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var remote uint16
			if tc.direct {
				site := deafSite(t, netip.AddrPortFrom(public, 0).String())
				remote = site.Port()
				var answered func(net.Conn)
				if tc.noAck {
					answered = func(net.Conn) { stopAcking(t, site) }
				}
				uploadAndLeave(t, direct, public.String(), site.Port(), tc.reset, answered)
			} else {
				site := deafSite(t, "127.0.0.1:0")
				exit.Route("stalled.lab:80", site.String())
				remote = uint16(exit.Port())
				uploadAndLeave(t, control, "stalled.lab", 80, tc.reset, nil)
			}
			began := time.Now()
			time.Sleep(legOutlives)
			left := waitingTo(t, remote, tc.noAck)
			if len(left) != 1 {
				t.Fatalf("%d sockets with data that waits (in flight: %v) %v after the leg's end, want the 1 that Xray leaves", len(left), tc.noAck, time.Since(began))
			}
			// The premise of the leg's charge: Xray waits in the write to this socket, and the
			// kernel's figures show it.
			if !left[0].WriteBlocked() {
				t.Errorf("the socket that Xray waits on is not read as one: %d bytes of memory", left[0].Mem())
			}
			n, err := xray.LabEnd(context.Background(), left)
			if err != nil || n != 1 {
				t.Fatalf("ended %d, %v", n, err)
			}
			lab.Eventually("the socket is gone", func() bool { return len(waitingTo(t, remote, tc.noAck)) == 0 })
		})
	}
	labStalledBeyondTheNumber(t, lab, direct, public)
	t.Run("direct reset, what the leg keeps", func(t *testing.T) { labTheLegIsBounded(t, lab, direct, public) })
	t.Run("direct, the buffer of the site's socket", func(t *testing.T) { labTheDirectSocketIsBounded(t, lab, direct, public) })
}

// holdingTo is the sockets to the port that hold data for it, closed by Xray or not.
func holdingTo(t *testing.T, port uint16) []xray.LabSock {
	t.Helper()
	all, err := xray.LabHolding(context.Background(), port)
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// What the lane PROXYANSWER added to the rule, on a real kernel and a real Xray. A site that ends
// its side: Xray closes the exit's socket 1 s later (uplinkOnly) and the kernel keeps it with its
// data, so the rule ends it at its second count, closed by then. A site that stops acknowledging after its connection has
// grown: the socket holds far more than the unsent data, and is ended for that memory long before
// the number of such sockets or the longer age would say so, while another tenant's upload that
// moves is left.
//
// Mutations it catches: the ended peer looked for in CLOSE_WAIT alone; CLOSE_WAIT not asked for; the memory not asked for, or read from the wrong
// attribute; a moving upload taken for a stalled one.
func labStalledBeyondTheNumber(t *testing.T, lab *xraylab.Lab, direct string, public netip.Addr) {
	ctx := context.Background()

	t.Run("direct, the site ends its side", func(t *testing.T) {
		site := drainingSite(t, netip.AddrPortFrom(public, 0).String(), time.Second)
		uploadAndLeave(t, direct, public.String(), site.Port(), true, nil)
		ends, err := xray.LabStalls(ctx, site.Port(), 0, 0, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if len(ends) != 1 || !ends[0].PeerEnded() {
			t.Fatalf("%d sockets to end, want the 1 whose peer ended its side", len(ends))
		}
		if n, err := xray.LabEnd(ctx, ends); err != nil || n != 1 {
			t.Fatalf("ended %d, %v", n, err)
		}
		// Long past the time at which Xray closes it, which would leave it to the kernel.
		time.Sleep(legOutlives)
		if n := len(holdingTo(t, site.Port())); n != 0 {
			t.Fatalf("%d sockets still hold data for the site", n)
		}
	})

	t.Run("direct reset, a site that drips", func(t *testing.T) {
		var slow atomic.Bool
		site := drippingSite(t, netip.AddrPortFrom(public, 0).String(), &slow)
		uploadAndLeave(t, direct, public.String(), site.Port(), true, func(c net.Conn) {
			chunk := make([]byte, 64<<10)
			for range 256 {
				if _, err := c.Write(chunk); err != nil {
					t.Fatalf("the warm-up: %v", err)
				}
			}
			slow.Store(true)
		})
		// The site takes more than the progress that starts the age of the number again.
		before := holdingTo(t, site.Port())
		time.Sleep(1500 * time.Millisecond)
		after := holdingTo(t, site.Port())
		if len(before) != 1 || len(after) != 1 || after[0].Acked()-before[0].Acked() < 64<<10 {
			t.Fatalf("%d then %d sockets, want one that carries over 64 KiB between two looks: the case proves nothing", len(before), len(after))
		}
		got, err := xray.LabStalls(ctx, site.Port(), 64<<10, 0, 5*time.Second, 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 {
			t.Fatalf("%d sockets to end over the memory bound, want the 1 to the dripping site", len(got))
		}
		t.Logf("the dripping socket holds %d bytes, write blocked %v", got[0].Mem(), got[0].WriteBlocked())
		if got[0].Mem() < 512<<10 {
			t.Fatalf("the socket holds %d bytes, too few to outlast the looks", got[0].Mem())
		}
		if n, err := xray.LabEnd(ctx, got); err != nil || n != 1 {
			t.Fatalf("ended %d, %v", n, err)
		}
		lab.Eventually("the data is gone", func() bool { return len(holdingTo(t, site.Port())) == 0 })
	})

	// The kernel counts our own FIN as a segment in flight, so a site that ends its side and
	// then acknowledges nothing leaves a socket that looks like an upload of one segment.
	//
	// Mutation it catches: a lone FIN taken for data that waits.
	t.Run("direct, a FIN that is never acknowledged is no stalled upload", func(t *testing.T) {
		site := drainingSite(t, netip.AddrPortFrom(public, 0).String(), time.Second)
		c, err := xraylab.Connect(direct, public.String(), site.Port())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
			t.Fatalf("no answer from the site: %v", err)
		}
		// Before the site's FIN, which comes 1 s after its answer: Xray closes 1 s after that,
		// and the acknowledgement of its FIN is a bare one.
		dropPureAcks(t, site)
		var closed []xray.LabSock
		lab.Eventually("Xray has closed the socket", func() bool {
			closed, err = xray.LabClosedTo(ctx, site.Port())
			return err == nil && len(closed) == 1
		})
		unacked, notsent := closed[0].Outstanding()
		if unacked != 1 || notsent != 0 {
			t.Fatalf("%d in flight and %d unsent, want the FIN alone: the case proves nothing", unacked, notsent)
		}
		if closed[0].Waits() {
			t.Errorf("a FIN alone, in %d bytes of memory, is read as data that waits", closed[0].Mem())
		}
		_, _ = xray.LabEnd(ctx, closed) // tidies up: the rule is what was checked
	})

	t.Run("direct reset, no acknowledgements after the window has grown", func(t *testing.T) {
		other := drainingSite(t, netip.AddrPortFrom(public, 0).String(), 0)
		steadyUpload(t, direct, public.String(), other.Port())
		site := drainingSite(t, netip.AddrPortFrom(public, 0).String(), 0)
		uploadAndLeave(t, direct, public.String(), site.Port(), true, func(c net.Conn) {
			chunk := make([]byte, 64<<10)
			for range 256 {
				if _, err := c.Write(chunk); err != nil {
					t.Fatalf("the warm-up: %v", err)
				}
			}
			time.Sleep(time.Second)
			stopAcking(t, site)
		})
		look := func(port uint16, limit uint64, ages ...time.Duration) []xray.LabSock {
			t.Helper()
			ends, err := xray.LabStalls(ctx, port, limit, ages...)
			if err != nil {
				t.Fatal(err)
			}
			return ends
		}
		const small = 64 << 10
		if got := look(site.Port(), small, 0, 9*time.Second); len(got) != 0 {
			t.Fatalf("%d ended before the age", len(got))
		}
		if got := look(site.Port(), 0, 0, 10*time.Second); len(got) != 0 {
			t.Fatalf("%d ended under the memory bound and before the longer age", len(got))
		}
		got := look(site.Port(), small, 0, 10*time.Second)
		if len(got) != 1 || !got[0].InFlight() {
			t.Fatalf("%d sockets to end over the memory bound, want the 1 with data in flight", len(got))
		}
		t.Logf("the stalled socket holds %d bytes", got[0].Mem())
		if got[0].Mem() < 256<<10 {
			t.Fatalf("the socket holds %d bytes: the window had not grown, so the case proves nothing", got[0].Mem())
		}
		if ends := look(other.Port(), small, 0, 10*time.Second, 30*time.Second); len(ends) != 0 {
			t.Fatal("another tenant's upload that moves was to be ended")
		}
		if n, err := xray.LabEnd(ctx, got); err != nil || n != 1 {
			t.Fatalf("ended %d, %v", n, err)
		}
		lab.Eventually("the socket is gone", func() bool { return len(waitingTo(t, site.Port(), true)) == 0 })
	})
}
