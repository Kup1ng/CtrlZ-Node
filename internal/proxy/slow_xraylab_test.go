//go:build ctrlz_xraylab

package proxy

// A page on port 80 that takes longer than the first-byte time is a slow page and not a dead exit
// (p4b-proxy 5.2 step 6, T-404-proxy-grant-2). Whether the leg through a real Xray stays open while
// nothing comes back, and whether the site is asked once, is Xray's to decide: a fake exit keeps the
// connection for as long as the test wants it to.

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

// Mutations: silence moves on on port 80 too (the client is closed, there is no other target); the
// request sent again after the first-byte time (the site is asked twice).
func TestLabASlowPlainPageIsAnsweredThroughARealExit(t *testing.T) {
	lab := xraylab.New(t, nil)
	exit := xraylab.NewExit(t, "slow")
	lab.Start()
	frag := exit.Fragment()
	lab.Config(xraylab.XC(1, 1, 1, frag))
	lab.WaitApplied(1, frag)
	lab.WaitHealthy(1)
	socks := lab.Socks(1)

	// The site answers more than twice the first-byte time after it has the request.
	site := listenTCP(t)
	var asked atomic.Int64
	go func() {
		for {
			c, err := site.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
					return
				}
				asked.Add(1)
				time.Sleep(5 * time.Second)
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow")
			}(c)
		}
	}()

	r := loopRig(t, 2000)
	exit.Route("slow.lab:80", site.Addr().String())
	tag := grantTag(t, 1)
	r.answerAll(func(l *sock.LinkLookup) *sock.LinkVerdict {
		return &sock.LinkVerdict{Kind: sock.VerdictProxy, Tag: tag,
			Targets: []sock.Target{{Socks: socks, Host: "slow.lab", Port: l.Port}}}
	})

	c := dialClient(t, r.addr(0))
	if _, err := io.WriteString(c, "GET /slow HTTP/1.1\r\nHost: slow.lab\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || !strings.HasSuffix(string(got), "slow") {
		t.Fatalf("got %q, %v; want the slow page", got, err)
	}
	if n := asked.Load(); n != 1 {
		t.Fatalf("the site was asked %d times, want once", n)
	}
}
