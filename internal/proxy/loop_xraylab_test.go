//go:build ctrlz_xraylab

package proxy

// The loop rule of p4b-proxy 5.6 through the real, pinned Xray (NODE-PROXY-1): the
// proxy dials a real slot inbound, Xray carries the name to the lab's exit, and the
// exit resolves it to the proxy. Every other test of the rule plays the way round
// with a fake that keeps the bytes as it likes; here Xray decides what of the first
// bytes comes back, and whether a hop's end reaches the one before it.

import (
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

func TestLabALoopThroughARealExitIsStopped(t *testing.T) {
	lab := xraylab.New(t, nil)
	exit := xraylab.NewExit(t, "loop")
	lab.Start()
	frag := exit.Fragment()
	lab.Config(xraylab.XC(1, 1, 1, frag))
	lab.WaitApplied(1, frag)
	lab.WaitHealthy(1)
	socks := lab.Socks(1)

	// A hop gives up its target after 2 s here, long enough for a cold Xray to have
	// brought the next arrival; a held one is closed after 4 s.
	r := loopRig(t, 2000)
	exit.Route("loop.lab:443", r.addr(1))
	exit.Route("loop.lab:80", r.addr(0))
	tag := grantTag(t, 1)
	r.answerAll(func(l *sock.LinkLookup) *sock.LinkVerdict {
		return &sock.LinkVerdict{Kind: sock.VerdictProxy, Tag: tag,
			Targets: []sock.Target{{Socks: socks, Host: "loop.lab", Port: l.Port}}}
	})
	asked := func(target string) (n int) {
		for _, s := range exit.Seen() {
			if s == target {
				n++
			}
		}
		return n
	}

	// TLS: the client's dial comes back once and goes no further.
	c := dialClient(t, r.addr(1))
	if _, err := c.Write(clientHello(t, "loop.lab")); err != nil {
		t.Fatal(err)
	}
	lab.Eventually("the hello that came back is closed as a loop", func() bool { return r.p.refused[rLoop].Load() == 1 })
	time.Sleep(time.Second)
	if n := asked("loop.lab:443"); n != 1 {
		t.Fatalf("the exit was asked %d times, want 1", n)
	}
	_ = c.Close()

	// Port 80, with a body, which has no first-byte wait: one dial for the client and
	// three for the exit, four of one account in all. The client is at another address
	// than the exit.
	p := dialFrom(t, "127.0.0.3", r.addr(0))
	if _, err := p.Write([]byte("POST /up HTTP/1.1\r\nHost: loop.lab\r\nContent-Length: 1048576\r\n\r\nabc")); err != nil {
		t.Fatal(err)
	}
	lab.Eventually("the fifth arrival is closed as a loop", func() bool { return r.p.refused[rLoop].Load() == 2 })
	time.Sleep(time.Second)
	if n := asked("loop.lab:80"); n != 4 {
		t.Fatalf("the exit was asked %d times, want 4", n)
	}
}
