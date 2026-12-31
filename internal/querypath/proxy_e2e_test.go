package querypath_test

// The production join of the proxy (T-055-verdict-B-1): a real agent, a real dns role with the
// query path joined and its proxy link, and the real proxy. The `locations` list reaches the
// Grants as a part of the agent publishes it, a client's query makes the Grant, its TLS connection
// goes out through the location's SOCKS inbound, and a list without the location ends it. No step
// is wired by hand: each is the query path's own.
//
// Linux only, as the other end-to-end tests. Host ports 5650 to 5673 (not 5500 to 5599: internal/dns/listen
// binds there in the same go test run).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/rules"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock/sockfake"
	"github.com/Kup1ng/CtrlZ-Node/internal/dnsrole"
	"github.com/Kup1ng/CtrlZ-Node/internal/proxy"
	"github.com/Kup1ng/CtrlZ-Node/internal/querypath"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// joinMark is the byte the exit answers once it has the client's first bytes.
const joinMark = 'X'

// joinSocks stands for the SOCKS inbound of the location: it records each target and keeps the
// connection until the other side ends it.
type joinSocks struct {
	ln      net.Listener
	mu      sync.Mutex
	targets []string
}

func newJoinSocks(t *testing.T) *joinSocks {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := &joinSocks{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *joinSocks) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	var greet [3]byte
	if _, err := io.ReadFull(br, greet[:]); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	var head [5]byte // 05 01 00 03 len
	if _, err := io.ReadFull(br, head[:]); err != nil || head[3] != 3 {
		return
	}
	rest := make([]byte, int(head[4])+2)
	if _, err := io.ReadFull(br, rest); err != nil {
		return
	}
	n := len(rest) - 2
	s.mu.Lock()
	s.targets = append(s.targets, net.JoinHostPort(string(rest[:n]), strconv.Itoa(int(rest[n])<<8|int(rest[n+1]))))
	s.mu.Unlock()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	if _, err := br.Read(make([]byte, 1)); err != nil {
		return
	}
	if _, err := c.Write([]byte{joinMark}); err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, br)
}

func (s *joinSocks) asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.targets...)
}

// joinListener is proxy.sock: the listener the query path serves its link on.
type joinListener struct {
	c    chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *joinListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.c:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *joinListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *joinListener) Addr() net.Addr { return &net.UnixAddr{} }

// runProxy runs the real proxy against the link listener and returns where its port 443 is, empty
// while it does not listen.
func runProxy(t *testing.T, link *joinListener, socks *joinSocks) func() string {
	t.Helper()
	var mu sync.Mutex
	bound := map[string]string{}
	p := proxy.New(proxy.Options{
		DialLink: func(ctx context.Context) (net.Conn, error) {
			dnsEnd, proxyEnd := sockfake.LinkPair()
			select {
			case link.c <- dnsEnd.Conn:
				return proxyEnd.Conn, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
		DialServe: func(context.Context) (net.Conn, error) { return nil, net.ErrClosed },
		DialTarget: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", socks.ln.Addr().String())
		},
		Listen: func(addr string) (net.Listener, error) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err == nil {
				mu.Lock()
				bound[addr[strings.LastIndex(addr, ":")+1:]] = l.Addr().String()
				mu.Unlock()
			}
			return l, err
		},
		Sys:   proxy.NewSys(),
		Retry: 100 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = p.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		return bound["443"]
	}
}

// joinHello is the ClientHello of a TLS client of a name.
func joinHello(t *testing.T, name string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake() }()
	buf := make([]byte, 16<<10)
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

// Mutations: the query path not handing the agent's messages to the Grants (the location is never
// known and no connection reaches the exit); End not set (the connection outlives its location).
func TestTheProxyIsJoinedToTheLocations(t *testing.T) {
	const loc, name = 5, "open.redirected.example.com"
	n := newNodeAt(t, 0)
	n.portBase = 5650
	locations := &agent.DNS{} // how a part of the agent (the Xray manager) talks to dns
	n.cfg.DNS = locations
	fu := newFakeUnbound(t, "127.0.0.1", 0, ipV1)

	pattern, err := rules.Parse("*.redirected.example.com")
	if err != nil {
		t.Fatal(err)
	}
	data, err := blob.Build(&blob.Spec{Default: blob.ActBypass, Rules: []blob.RuleSpec{{ID: [16]byte{1}, Pattern: pattern,
		Action: blob.ActRedirect, Target: &blob.TargetSpec{Kind: blob.TargetLocation, Location: loc}}}})
	if err != nil {
		t.Fatal(err)
	}
	ep, claim := endpoint(1, storetest.Hash(data))
	table := storetest.Table(3, 0)
	table.Pairs[0].LocationBitmap = []byte{1 << loc}
	n.addEntry([][]byte{data}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{ep},
		PutClaims: []*policyv1.ClaimRecord{claim}, PairTable: table})
	n.startAgent()
	s, err := n.hub.NextSession(15 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Send(serverTime())
	_ = s.Send(nodeConfigMsg(nodeConfig(1, commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE)))
	_ = s.Send(headNotice(1))
	if _, err := s.Wait(90*time.Second, func(m *hubv1.NodeMessage) bool { return m.GetApplyResult().GetSeq() == 1 && m.GetApplyResult().Ok }); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "the NodeConfig", func() bool { return lastNodeVersion(s) == 1 })
	_ = s.Send(n.certBundleMsg())
	eventually(t, 30*time.Second, "the zone key", func() bool { return n.keyFiles() >= 1 })

	link := &joinListener{c: make(chan net.Conn, 4), done: make(chan struct{})}
	n.startDNSWith(fu.addr, func(dc *dnsrole.Config) {
		dc.Build = querypath.Factory(querypath.Options{LocalUnbound: netip.MustParseAddrPort(fu.addr), IntervalUnit: 200 * time.Millisecond,
			// No catalogue is installed here, and with none every name is never-proxied (D42).
			NeverProxied: func(names.Name) bool { return false },
			Proxy: &querypath.ProxyOptions{Get: sockfake.GetUID,
				Listen: func() (net.Listener, uint32, error) { return link, sockfake.UIDProxy, nil }}})
	})
	socks := newJoinSocks(t)
	port443 := runProxy(t, link, socks)
	publish := func(cfgs ...sock.LocationConfig) {
		t.Helper()
		list := &sock.Locations{Guard: true, Configs: append([]sock.LocationConfig{}, cfgs...)}
		if err := locations.Publish(&sock.Msg{Type: sock.TypeLocations, Locations: list}); err != nil {
			t.Fatal(err)
		}
	}
	publish(sock.LocationConfig{ID: bytes.Repeat([]byte{1}, 16), Location: loc,
		Socks: netip.MustParseAddrPort(socks.ln.Addr().String()).String(), Exit: bytes.Repeat([]byte{2}, 8), Priority: 1, Healthy: true})

	c := &clients{n: n}
	hello := joinHello(t, name)
	var open net.Conn
	eventually(t, 90*time.Second, "a connection through the location", func() bool {
		r, err := c.tcp("127.0.0.1", q(name, dns.TypeA))
		addr := port443()
		if err != nil || !hasA(r, proxyIPText) || addr == "" {
			return false
		}
		cn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return false
		}
		_ = cn.SetDeadline(time.Now().Add(3 * time.Second))
		var b [1]byte
		if _, err := cn.Write(hello); err == nil {
			if k, _ := cn.Read(b[:]); k == 1 && b[0] == joinMark {
				open = cn
				return true
			}
		}
		_ = cn.Close()
		return false
	})
	t.Cleanup(func() { _ = open.Close() })
	if got := socks.asked(); len(got) == 0 || got[len(got)-1] != name+":443" {
		t.Fatalf("the location was asked for %v, want %s:443", got, name)
	}

	publish() // the location is gone
	_ = open.SetDeadline(time.Now().Add(20 * time.Second))
	k, err := open.Read(make([]byte, 1))
	var ne net.Error
	if k != 0 || err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("the connection through the removed location stayed: %d bytes, %v", k, err)
	}
}
