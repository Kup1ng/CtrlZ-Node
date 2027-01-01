//go:build linux && ctrlz_xraylab

package proxylab

// The case bind of p4b-proxy 15.6 (the bind change of 9.1, T-007): the hub moves the node's
// PROXY_IP while connections are open through it, and then its DNS_IP while it is asked. The unit
// tests of the agent and of dns decide the order against fakes; here real units bind real
// addresses, real nft renders the table and a real Xray is rebuilt under open connections.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// The spares of the case. agent.conf and the Endpoint Table name the first two, which nothing
// moves: an address that either of them names stays in Xray's deny list for good, by design, so the
// addresses the case moves are named by the NodeConfig alone.
const (
	bindConfDNS    = "11.90.1.11" // agent.conf's dns_bind_ip, which the Plain-only start binds
	bindTableProxy = "11.90.1.12" // the table's proxy_ip of this node
	bindProxyTo    = "11.90.1.21" // PROXY_IP after its change
	bindDNSTo      = "11.90.1.22" // DNS_IP after its change
)

// The accounts of the case. Account 0 and the three after it hold the echoing connections.
const (
	bindGranted  = 30 // asks once before the change and never again
	bindProber   = 31 // probes the proxy's two addresses
	bindStranger = 32 // never asks
	bindAsker    = 60 // the Endpoint of the DNS probes, from this source and the one after it
)

const probeTimeout = 3 * time.Second

func bindName(acct int) string { return fmt.Sprintf("m%d-0.l2.site.lab", acct) }

// bindWorld gives the host the spares and takes the node's own addresses out of agent.conf and the
// table. scripts/proxy-lab.sh takes the addresses away with the link before the next case.
func bindWorld(t *testing.T) {
	t.Helper()
	if shared != nil {
		t.Fatal("bind needs a process of its own: the node's identity is written when the lab is made")
	}
	labSelf.confDNS, labSelf.confProxy = bindConfDNS, ""
	labSelf.tableDNS, labSelf.tableProxy = bindConfDNS, bindTableProxy
	for _, a := range []string{bindConfDNS, bindProxyTo, bindDNSTo} {
		if _, err := run("ip", "addr", "replace", a+"/32", "dev", "ctrlz-h"); err != nil {
			t.Fatal(err)
		}
	}
}

// Mutations it catches: a proxy or a dns that closes the old listener before the new one serves,
// or serves only some of the five protocols on the new one; a restart of either in place of the
// second listener; a move that drops the Grant table; an agent that gives nftables only the new
// address while a move is under way, or keeps the old one past its grace; a change of the node's
// addresses that does not rebuild Xray, or one that ends the drain the change before it began (so
// that every connection opened before the first change is cut); a taken port that stops the old
// listener, or that no bind_error reports.
func TestFaultBind(t *testing.T) {
	if os.Getenv(EnvLab) == "1" {
		bindWorld(t)
	}
	k := newFault(t, "bind", nodeConfig(configSet(nLocations)))
	s, r := k.lab, k.r
	proxyFrom, proxyTo := netip.MustParseAddr(proxyIP), netip.MustParseAddr(bindProxyTo)
	dnsFrom, dnsTo := netip.MustParseAddr(dnsIP), netip.MustParseAddr(bindDNSTo)

	// Before: one slot, the table naming the addresses of the NodeConfig alone.
	first := activeSlot()
	other := map[string]string{"a": "b", "b": "a"}[first]
	if active(slotUnit(other)) {
		t.Fatalf("slot %s is draining at the start, so the case cannot tell what ends a drain", other)
	}
	pidDNS, pidProxy := unitProp(unitDNS, "MainPID"), unitProp(unitProxy, "MainPID")
	if pidDNS == "" || pidDNS == "0" || pidProxy == "" || pidProxy == "0" {
		t.Fatalf("no main process of dns (%q) or of the proxy (%q)", pidDNS, pidProxy)
	}
	samePIDs := func(after string) {
		t.Helper()
		d, p := unitProp(unitDNS, "MainPID"), unitProp(unitProxy, "MainPID")
		r.check(d == pidDNS && p == pidProxy, "%s: ctrlz-dns went from process %s to %s and ctrlz-proxy from %s to %s: a move restarts neither",
			after, pidDNS, d, pidProxy, p)
	}
	say := func(prefix string, broken []string) {
		for _, b := range broken {
			r.check(false, "%s: %s", prefix, b)
		}
	}
	n := k.nftTable()
	say("before the change", append(n.judgeOnly(proxyTo, proxyFrom), n.judgeOnly(dnsTo, dnsFrom)...))

	held := k.hold("m", 0, 4, 10, 2)
	for _, a := range []int{bindGranted, bindProber} {
		if ip, err := k.askOnce(accountSrc(a), a, bindName(a)); err != nil || ip != proxyIP {
			t.Fatalf("account %d has no Grant before the change: %q, %v", a, ip, err)
		}
	}
	// Refused without a Grant, so that what opens below opens because of its Grant.
	strange := func(addr string) {
		t.Helper()
		c, _, err := openProxiedAt(s.dialer, addr, accountSrc(bindStranger), bindName(bindStranger), cmdIdle, probeTimeout)
		if err == nil {
			_ = c.Close()
		}
		r.check(err != nil, "a source that never asked opened a connection on %s", addr)
	}
	strange(proxyIP)
	kept := func(addr string) {
		t.Helper()
		c, _, err := openProxiedAt(s.dialer, addr, accountSrc(bindGranted), bindName(bindGranted), cmdIdle, probeTimeout)
		if err == nil {
			_ = c.Close()
		}
		r.check(err == nil, "a Grant from before the change opens nothing on %s: %v", addr, err)
	}

	// ---- PROXY_IP, under open connections and the tenant's DNS
	k.tn.mark(t)
	said := k.watchBind()
	cfg := nodeConfig(configSet(nLocations))
	cfg.ProxyBindIp, cfg.ProxyAdvertisedIp = ip4(bindProxyTo), ip4(bindProxyTo)
	changed := time.Now()
	s.hub.configure(cfg)

	var refused error // why the last probe that failed did
	probe := func(addr string) reach {
		c, _, err := openProxiedAt(s.dialer, addr, accountSrc(bindProber), bindName(bindProber), cmdIdle, probeTimeout)
		if err != nil {
			refused = err
			return 0
		}
		_ = c.Close()
		return reachProxy
	}
	var rounds []bindRound
	var both bool
	var notBoth []string
	var switched time.Time
	var second string
	moved := eventually(4*time.Minute, time.Second, func() bool {
		old := probe(proxyIP)
		round := bindRound{old: old, new: probe(bindProxyTo)}
		rounds = append(rounds, round)
		if round == (bindRound{}) {
			t.Logf("neither proxy address opened: %v", refused)
		}
		if switched.IsZero() {
			if slot := activeSlot(); slot != first && active(slotUnit(slot)) {
				second, switched = slot, time.Now()
			}
		}
		n := k.nftTable()
		if !both {
			notBoth = n.judgeBoth(proxyFrom, proxyTo)
			both = len(notBoth) == 0
		}
		return round == (bindRound{new: reachProxy}) && len(n.judgeOnly(proxyFrom, proxyTo)) == 0
	})
	r.add("proxy_rounds", len(rounds))
	r.add("proxy_done_s", time.Since(changed).Seconds())
	say("the move of the proxy", judgeMove(rounds, reachProxy))
	r.check(both, "the table never named both proxy addresses: %v", notBoth)
	n = k.nftTable()
	say("after the move of the proxy", n.judgeOnly(proxyFrom, proxyTo))
	r.check(moved, "the move of the proxy had not ended after 4 min")
	for v := range said() {
		r.check(v == hubv1.BindError_BIND_ERROR_UNSPECIFIED, "bind_error said %v during the move of the proxy", v)
	}
	k.listening(proxyIP, bindProxyTo)

	// The addresses are in Xray's base, so its idle slot is built with the new ones, and the one
	// with the held connections drains.
	if switched.IsZero() {
		t.Fatalf("a change of PROXY_IP did not rebuild Xray in the idle slot, so there is no drain to judge")
	}
	for _, f := range []struct {
		slot     string
		has, not netip.Addr
	}{{second, proxyTo, proxyFrom}, {first, proxyFrom, proxyTo}} {
		b, err := os.ReadFile(etcDir + "/xray/" + f.slot + ".json")
		if err != nil {
			t.Fatal(err)
		}
		deny, err := cidrsOf(b)
		if err != nil {
			t.Fatal(err)
		}
		r.check(covers(deny, f.has) && !covers(deny, f.not), "the finalRules of slot %s: they cover %v: %v, and %v: %v",
			f.slot, f.has, covers(deny, f.has), f.not, covers(deny, f.not))
	}
	kept(bindProxyTo)
	strange(bindProxyTo)
	alive := echoes(held)
	r.add("proxy_held", fmt.Sprintf("%d/%d", alive, len(held)))
	r.check(alive == len(held), "%d of %d connections opened before the change of PROXY_IP still carry bytes", alive, len(held))
	p := k.tn.report(t)
	p.countDNS(r, "proxy_", s.baseline) // the lines on speed are other cases'
	r.check(p.DoTFailed == 0 && p.Redials == 0, "the move of the proxy cost DNS: %d of %d new DoT connections failed, %d kept ones were dialled again",
		p.DoTFailed, p.DoTTried, p.Redials)
	p.judgeHeld(r, "proxy_")
	samePIDs("after the move of the proxy")
	// The tenant asks the DNS_IP that now moves; the probes below ask both.
	k.tn.stop()

	// ---- DNS_IP, with a port of the new address taken first
	// A round in which neither address answered everything breaks every judge, so it says why.
	ask := func() bindRound {
		old, oldWhy := k.askAll(dnsIP, accountSrc(bindAsker))
		now, newWhy := k.askAll(bindDNSTo, accountSrc(bindAsker+1))
		if old != reachDNS && now != reachDNS {
			t.Logf("the old address: %s; the new one: %s", oldWhy, newWhy)
		}
		return bindRound{old: old, new: now}
	}
	before := ask()
	r.check(before == (bindRound{old: reachDNS}), "before the change DNS_IP answered %v and the new address %v", before.old, before.new)
	// DoQ's is the last socket dns binds, so the five before it are open when it fails.
	taken, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(bindDNSTo), Port: 853})
	if err != nil {
		t.Fatalf("the port that is to be taken: %v", err)
	}
	t.Cleanup(func() { _ = taken.Close() })
	cfg = nodeConfig(configSet(nLocations))
	cfg.ProxyBindIp, cfg.ProxyAdvertisedIp = ip4(bindProxyTo), ip4(bindProxyTo)
	cfg.DnsBindIp, cfg.DnsAdvertisedIp = ip4(bindDNSTo), ip4(bindDNSTo)
	said = k.watchBind()
	changed = time.Now()
	s.hub.configure(cfg)
	var blocked []bindRound
	reported := 0
	eventually(2*time.Minute, time.Second, func() bool {
		blocked = append(blocked, ask())
		if s.hub.heartbeat().GetBindError() == hubv1.BindError_BIND_ERROR_DNS_FAILED {
			reported++
		}
		// The old address is held to serving after the report too, not only up to it.
		return reported >= takenRounds
	})
	r.add("taken_rounds", len(blocked))
	r.add("dns_failed_s", time.Since(changed).Seconds())
	r.check(reported > 0, "a taken port of the new DNS_IP was never reported as dns_failed")
	say("with a port taken", judgeTaken(blocked, reachDNS))
	say("with a port taken", k.nftTable().judgeBoth(dnsFrom, dnsTo))
	if err := taken.Close(); err != nil {
		t.Fatal(err)
	}

	// The port is free: dns tries again by itself.
	released := time.Now()
	rounds = nil
	eventually(2*time.Minute, time.Second, func() bool {
		rounds = append(rounds, ask())
		return rounds[len(rounds)-1] == (bindRound{new: reachDNS})
	})
	r.add("dns_moved_s", time.Since(released).Seconds())
	say("the table while dns moves", k.nftTable().judgeBoth(dnsFrom, dnsTo))
	r.check(eventually(time.Minute, time.Second, func() bool {
		hb := s.hub.heartbeat()
		return hb != nil && hb.GetBindError() == hubv1.BindError_BIND_ERROR_UNSPECIFIED
	}), "bind_error stayed %v after the move of dns", s.hub.heartbeat().GetBindError())
	for v := range said() {
		r.check(v == hubv1.BindError_BIND_ERROR_UNSPECIFIED || v == hubv1.BindError_BIND_ERROR_DNS_FAILED,
			"bind_error said %v during the move of dns", v)
	}
	gone := eventually(3*time.Minute, time.Second, func() bool { return len(k.nftTable().judgeOnly(dnsFrom, dnsTo)) == 0 })
	r.check(gone, "the grace of the old DNS_IP had not ended after 3 min")
	say("after the move of dns", k.nftTable().judgeOnly(dnsFrom, dnsTo))
	rounds = append(rounds, ask())
	say("the move of dns", judgeMove(rounds, reachDNS))
	r.add("dns_rounds", len(rounds))
	k.listening(dnsIP, bindDNSTo)

	// Both moves are over, well inside the drain the first one began, and nothing has ended it.
	since := time.Since(switched)
	r.add("drain_age_s", since.Seconds())
	r.check(since < 9*time.Minute, "the drain of 10 min was %v old when it was judged, which says nothing", since.Round(time.Second))
	r.check(activeSlot() == second && active(slotUnit(first)),
		"the second change of the node's addresses ended the drain of the first: slot %s is in charge, slot %s running: %v",
		activeSlot(), first, active(slotUnit(first)))
	alive = echoes(held)
	r.add("held", fmt.Sprintf("%d/%d", alive, len(held)))
	r.check(alive == len(held), "%d of %d connections opened before the first change still carry bytes", alive, len(held))
	kept(bindProxyTo)
	samePIDs("at the end")

	k.mem.judge(r)
	r.done()
}

// nftTable is the agent's table as nft holds it now. It is replaced in one transaction, so there is
// no moment without one.
func (k *kase) nftTable() nftAddrs {
	k.t.Helper()
	out, err := run("nft", "-j", "list", "table", "inet", nftTable)
	if err != nil {
		k.t.Fatal(err)
	}
	n, err := readNFT([]byte(out))
	if err != nil {
		k.t.Fatal(err)
	}
	return n
}

// listening holds the host's sockets to having left one address for the other.
func (k *kase) listening(gone, now string) {
	k.t.Helper()
	out, err := run("ss", "-Hlntu")
	if err != nil {
		k.t.Fatal(err)
	}
	old := boundTo(out, netip.MustParseAddr(gone))
	k.r.check(len(old) == 0, "%s still has sockets: %s", gone, strings.Join(old, ", "))
	k.r.check(len(boundTo(out, netip.MustParseAddr(now))) != 0, "no socket is bound to %s", now)
}

// watchBind gathers the bind_error values of the Heartbeats until the returned function is called.
func (k *kase) watchBind() (stop func() map[hubv1.BindError]bool) {
	var mu sync.Mutex
	seen := map[hubv1.BindError]bool{}
	end := every(500*time.Millisecond, func() {
		if hb := k.lab.hub.heartbeat(); hb != nil {
			mu.Lock()
			seen[hb.GetBindError()] = true
			mu.Unlock()
		}
	})
	k.t.Cleanup(end)
	return func() map[hubv1.BindError]bool {
		end()
		mu.Lock()
		defer mu.Unlock()
		return seen
	}
}

// ---- one question over each transport

// askAll asks addr over every transport at once, from src. Plain DNS is asked by a source with no
// IP claim, which dns refuses, and a refusal is a listener. The others name an Endpoint and must be
// answered with the proxy's address, so that a listener with no query path behind it does not count.
// why says what each transport that did not answer met.
func (k *kase) askAll(addr, src string) (got reach, why string) {
	sni := rid(bindAsker) + "." + zoneName
	conf := func(next ...string) *tls.Config {
		return &tls.Config{ServerName: sni, RootCAs: k.lab.roots, NextProtos: next, MinVersion: tls.VersionTLS12}
	}
	at := func(port int) *net.UDPAddr {
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(addr), uint16(port)))
	}
	asks := map[reach]func() error{
		reachUDP: func() error {
			c, err := k.lab.dialer.udp(src, addr+":53")
			if err != nil {
				return err
			}
			defer c.Close()
			_, err = exchange(c)
			return err
		},
		reachTCP: func() error {
			c, err := k.lab.dialer.dial(src, addr+":53", probeTimeout)
			if err != nil {
				return err
			}
			defer c.Close()
			_, err = exchange(c)
			return err
		},
		reachDoT: func() error {
			c, err := k.lab.dialer.dial(src, addr+":853", probeTimeout)
			if err != nil {
				return err
			}
			defer c.Close()
			return redirected(exchange(tls.Client(c, conf())))
		},
		reachDoH: func() error {
			tr := &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: true, TLSClientConfig: conf(),
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					return k.lab.dialer.dial(src, addr+":443", probeTimeout)
				}}
			defer tr.CloseIdleConnections()
			return askHTTPS(tr, addr)
		},
		reachDoH3: func() error {
			tr, done, err := quicFrom(src)
			if err != nil {
				return err
			}
			defer done()
			h := &http3.Transport{TLSClientConfig: conf("h3"),
				Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
					return tr.Dial(ctx, at(443), tc, qc)
				}}
			defer h.Close()
			return askHTTPS(h, addr)
		},
		reachDoQ: func() error {
			tr, done, err := quicFrom(src)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
			defer cancel()
			conn, err := tr.Dial(ctx, at(853), conf("doq"), &quic.Config{})
			if err != nil {
				return err
			}
			defer func() { _ = conn.CloseWithError(0, "") }()
			str, err := conn.OpenStreamSync(ctx)
			if err != nil {
				return err
			}
			_ = str.SetDeadline(time.Now().Add(probeTimeout))
			b, err := question(0).Pack()
			if err != nil {
				return err
			}
			if _, err := str.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)); err != nil {
				return err
			}
			_ = str.Close()
			all, err := io.ReadAll(str)
			if err != nil || len(all) < 2 {
				return fmt.Errorf("a DoQ reply of %d bytes: %w", len(all), err)
			}
			m := new(dns.Msg)
			return redirected(m, m.Unpack(all[2:]))
		},
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var failed []string
	for bit, f := range asks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := f()
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed = append(failed, fmt.Sprintf("%v: %v", bit, err))
				return
			}
			got |= bit
		}()
	}
	wg.Wait()
	slices.Sort(failed)
	return got, strings.Join(failed, ", ")
}

// question asks for a name that redirects to the proxy.
func question(id uint16) *dns.Msg {
	m := new(dns.Msg).SetQuestion(dns.Fqdn(tenantName(1)), dns.TypeA)
	m.Id = id
	return m
}

// exchange asks over a connected socket: a datagram on UDP, a framed message on a stream.
func exchange(c net.Conn) (*dns.Msg, error) {
	_ = c.SetDeadline(time.Now().Add(probeTimeout))
	d := &dns.Conn{Conn: c}
	q := question(dns.Id())
	if err := d.WriteMsg(q); err != nil {
		return nil, err
	}
	m, err := d.ReadMsg()
	if err == nil && m.Id != q.Id {
		err = errors.New("the reply to another question")
	}
	return m, err
}

// redirected says whether m is the Redirect to the proxy's address as it is after its move.
func redirected(m *dns.Msg, err error) error {
	if err != nil {
		return err
	}
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok && a.A.String() == bindProxyTo {
			return nil
		}
	}
	return fmt.Errorf("answered %s with no Redirect", dns.RcodeToString[m.Rcode])
}

// askHTTPS asks over DoH or DoH3, whichever tr speaks.
func askHTTPS(tr http.RoundTripper, addr string) error {
	b, err := question(0).Pack()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+net.JoinHostPort(addr, "443")+"/"+rid(bindAsker)+"tokenx", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Host = rid(bindAsker) + "." + zoneName
	// A RoundTrip error, unlike one of http.Client, does not carry the URL and so not the token.
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return fmt.Errorf("no HTTPS reply: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP status %d: %w", resp.StatusCode, err)
	}
	m := new(dns.Msg)
	return redirected(m, m.Unpack(body))
}

// quicFrom is a QUIC transport on a socket of the client namespace, from src.
func quicFrom(src string) (*quic.Transport, func(), error) {
	var pc *net.UDPConn
	if err := inNS(nsClient, func() (err error) {
		pc, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(src)})
		return err
	}); err != nil {
		return nil, nil, err
	}
	tr := &quic.Transport{Conn: pc}
	return tr, func() {
		_ = tr.Close()
		_ = pc.Close()
	}, nil
}
