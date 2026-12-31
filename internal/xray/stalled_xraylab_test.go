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
	"testing"
	"time"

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
func uploadAndLeave(t *testing.T, socks, host string, port uint16, reset bool, answered func()) {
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
		answered()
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
				var answered func()
				if tc.noAck {
					answered = func() { stopAcking(t, site) }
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
			n, err := xray.LabEnd(context.Background(), left)
			if err != nil || n != 1 {
				t.Fatalf("ended %d, %v", n, err)
			}
			lab.Eventually("the socket is gone", func() bool { return len(waitingTo(t, remote, tc.noAck)) == 0 })
		})
	}
}
