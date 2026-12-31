//go:build linux && ctrlz_xraylab

package proxylab

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// The exits whose sessions outlive their handler (p4b-proxy 7.2, 7.5 step 5), and the node filtered
// from outside while such a drain runs.

const (
	wgPort         = 51820
	wgAcct         = 240 // and 241, which holds connections through another config
	stateAcct      = 250 // 250 and 251 before the change, 252 and 253 after it
	h3Name         = "h3.lab"
	hyName         = "hy.lab"
	hyAuth         = "lab-hysteria" // of the lab's own server; guards nothing
	exitPortBefore = 443
	exitPortAfter  = 8443
)

func wgKey(t testing.TB) (private, public string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// The user of a wireguard exit loses its open connections at each change, and so does everyone whose
// connection the old slot carried (owner question 7); no device, socket or session stays behind.
//
// Mutations it catches: an old slot that drains with its device (two devices of one key, the old
// connections alive, a session and a process too many); a removed config whose device stays in the
// running process; an added one that is given a rebuild and so cuts what is open.
func TestFaultWireguard(t *testing.T) {
	s := setup(t)
	serverKey, serverPub := wgKey(t)
	clientKey, clientPub := wgKey(t)
	s.far.startXray(t, "wg-exit", map[string]any{"listen": wgIP, "port": wgPort, "protocol": "wireguard",
		"settings": map[string]any{"secretKey": serverKey, "peers": []any{map[string]any{"publicKey": clientPub,
			"allowedIPs": []any{"10.9.0.2/32"}}}}}, exitIP+":"+strconv.Itoa(originPort), udpListens(wgIP, wgPort),
		// The node's Xray asks for probe.lab and w*.site.lab through the tunnel, at 1.1.1.1.
		resolverRoute)
	sessions := watchSessions(t, netip.AddrPortFrom(netip.MustParseAddr(wgIP), wgPort))

	plain := configSet(nLocations)
	without := []*hubv1.XrayConfig{plain[0], plain[1], plain[3]}
	withWG := func(keepAlive int) []*hubv1.XrayConfig {
		return withExits(map[int]string{3: wireguardFragment(clientKey, serverPub, wgIP+":"+strconv.Itoa(wgPort), keepAlive)})
	}
	k := newFault(t, "wireguard", nodeConfig(plain))
	load := k.background(1, 2, 4)
	time.Sleep(20 * time.Second)
	before := countFootprint(t)
	before.add(k.r, "before_")
	k.r.add("before_sessions", sessions()[0])
	k.r.check(sessions()[0] == 0 && before.procs == 1, "before the first add: %d sessions at the server, %d Xray processes", sessions()[0], before.procs)

	// counted holds the node, 20 s after a change, to the count of its running set.
	counted := func(stage string, configs, devices, udp int) footprint {
		time.Sleep(20 * time.Second)
		f, n := countFootprint(t), sessions()[0]
		f.add(k.r, stage+"_")
		k.r.add(stage+"_sessions", n)
		k.r.check(f.links == before.links, "%s: %d network devices, %d before the first add", stage, f.links, before.links)
		k.r.check(f.listen-configs == before.listen-len(plain), "%s: %d listening sockets for %d configs, %d for %d before",
			stage, f.listen, configs, before.listen, len(plain))
		k.r.check(udp < 0 || f.udp == udp, "%s: %d UDP sockets, want %d", stage, f.udp, udp)
		k.r.check(f.procs == 1, "%s: %d Xray processes", stage, f.procs)
		k.r.check(n == devices, "%s: %d sessions at the server, want %d", stage, n, devices)
		return f
	}
	quiet := func(stage string, mark bgMark) {
		load.judge(k.r, stage+"_load", mark)
		k.tn.report(t).judgeAs(k.r, stage+"_tenant_", k.lab.baseline)
	}
	var during footprint
	// add is live: nothing is rebuilt and nothing open is cut.
	add := func(stage string, cfg []*hubv1.XrayConfig) {
		others := k.hold("y", wgAcct+1, 1, 10, 2)
		slot := activeSlot()
		k.tn.mark(t)
		mark := load.mark()
		asked := s.far.resolver.stats(t).ViaExit
		k.lab.hub.configure(nodeConfig(cfg))
		k.r.check(k.configsHealthy(nodeConfig(cfg), 90*time.Second), "%s: the wireguard exit is not healthy within 90 s", stage)
		through := k.hold("w", wgAcct, 1, 10, 3)
		// The path the stage stands on: the names behind the tunnel were resolved through it.
		asked = s.far.resolver.stats(t).ViaExit - asked
		k.r.add(stage+"_names_asked_through_tunnel", asked)
		k.r.check(asked > 0, "%s: the resolver was asked for no name through the tunnel, so the exit did not resolve one there", stage)
		f := counted(stage, len(cfg), 1, -1)
		if during.udp == 0 {
			during = f
			k.r.check(f.udp > before.udp, "%s: the device adds no UDP socket, so the count sees nothing", stage)
		} else {
			k.r.check(f.udp == during.udp, "%s: %d UDP sockets, %d after the first add", stage, f.udp, during.udp)
		}
		k.r.check(activeSlot() == slot, "%s: the slot changed for an add", stage)
		k.r.check(echoes(others) == len(others) && echoes(through) == len(through), "%s: connections were cut or do not work", stage)
		quiet(stage, mark)
		closeAll(others)
		closeAll(through)
	}
	// change is an edit or a removal: the old slot stops at the switch, with all it carries.
	change := func(stage string, cfg []*hubv1.XrayConfig, udp, devices int) {
		open := append(k.hold("w", wgAcct, 1, 10, 3), k.hold("y", wgAcct+1, 1, 10, 2)...)
		slot := activeSlot()
		var procs atomic.Int64
		uid, _ := lookupIDs(t, "ctrlz-xray", "ctrlz-xray")
		stopSample := every(100*time.Millisecond, func() { peak(&procs, int64(xrayProcs(uid))) })
		defer stopSample()
		k.tn.mark(t)
		at := time.Now()
		k.lab.hub.configure(nodeConfig(cfg))
		switched := eventually(90*time.Second, 500*time.Millisecond, func() bool {
			s := activeSlot()
			return s != slot && active(slotUnit(s))
		})
		k.r.add(stage+"_switch_after", time.Since(at))
		k.r.check(switched, "%s: no switch of the slot within 90 s", stage)
		k.r.check(eventually(30*time.Second, 500*time.Millisecond, func() bool { return !active(slotUnit(slot)) }),
			"%s: the old slot still runs 30 s after the switch", stage)
		gone := ended(open, 10*time.Second)
		stopSample()
		k.r.add(stage+"_ended", fmt.Sprintf("%d/%d", gone, len(open)))
		k.r.check(gone == len(open), "%s: %d of the %d connections of the old slot are still open", stage, len(open)-gone, len(open))
		k.r.add(stage+"_procs_peak", procs.Load())
		k.r.check(procs.Load() >= 2, "%s: the process count never saw the second slot", stage)
		k.tn.report(t).judgeDNS(k.r, stage+"_switch_tenant_", k.lab.baseline)
		k.tn.reopen(t)
		k.tn.mark(t)
		mark := load.mark()
		counted(stage, len(cfg), devices, udp)
		quiet(stage, mark)
		closeAll(open)
	}

	add("add", withWG(5))
	change("edit", withWG(6), during.udp, 1)
	change("delete", without, before.udp, 0)
	deleted := time.Now()
	k.tn.mark(t)
	time.Sleep(2*time.Minute - time.Since(deleted))
	k.tn.report(t).judgeAs(k.r, "between_tenant_", k.lab.baseline)
	add("again", withWG(5))
	k.tn.mark(t)
	time.Sleep(10 * time.Second)
	k.finish()
}

// certFiles writes a certificate of the lab's CA for name, for a server of the far side.
func (f *farSide) certFiles(t testing.TB, name string) map[string]any {
	t.Helper()
	l := f.ca.issue(t, name, []string{name}, nil, serverAuth)
	dir := t.TempDir()
	cert, key := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	for path, b := range map[string][]byte{cert: f.ca.chain(l), key: l.keyPEM} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return map[string]any{"certificateFile": cert, "keyFile": key}
}

// flow reads a download and says when it ended.
type flow struct {
	bytes atomic.Int64
	end   atomic.Int64 // unix nanoseconds, 0 while it runs
}

func follow(c net.Conn) *flow {
	f := &flow{}
	go func() {
		b := make([]byte, 32<<10)
		for {
			n, err := c.Read(b)
			f.bytes.Add(int64(n))
			if err != nil {
				f.end.Store(time.Now().UnixNano())
				return
			}
		}
	}()
	return f
}

// held is what a user keeps open through the two stateful exits: idle connections that say a byte
// now and then, and one download through each.
type held struct {
	echo  []net.Conn
	downs []net.Conn
	flows []*flow
}

func (k *kase) holdStateful(prefix string, first int) *held {
	k.t.Helper()
	h := &held{}
	for i, location := range []int{2, 3} {
		acct := first + i
		h.echo = append(h.echo, k.hold(prefix, acct, 1, 10, location)...)
		c, _, err := openProxied(k.lab.dialer, accountSrc(acct), fmt.Sprintf("%s%d-0.l%d.site.lab", prefix, acct, location), cmdPaced, 10*time.Second)
		if err != nil {
			k.t.Fatalf("the download through location %d: %v", location, err)
		}
		k.t.Cleanup(func() { _ = c.Close() })
		h.downs, h.flows = append(h.downs, c), append(h.flows, follow(c))
	}
	return h
}

func (h *held) running() int {
	n := 0
	for _, f := range h.flows {
		if f.end.Load() == 0 {
			n++
		}
	}
	return n
}

// An edit of a stateful exit cuts nothing: what is open goes on in the old slot until its drain of
// 10 min ends, and then nothing of that slot is left. The router case runs inside the drain.
//
// Mutations it catches: an edit applied to the running process (the old session stays beside the new
// one, the counts are high after); an old slot stopped at the switch (the connections end early);
// a drain that never ends (two processes after 11 min).
func TestFaultStateful(t *testing.T) {
	s := setup(t)
	var servers []netip.AddrPort
	for _, port := range []int{exitPortBefore, exitPortAfter} {
		s.far.startXray(t, "h3-exit-"+strconv.Itoa(port), map[string]any{"listen": h3IP, "port": port, "protocol": "vless",
			"settings": map[string]any{"clients": []any{map[string]any{"id": labUUID}}, "decryption": "none"},
			"streamSettings": map[string]any{"method": "xhttp", "security": "tls",
				"tlsSettings":   map[string]any{"alpn": []any{"h3"}, "certificates": []any{s.far.certFiles(t, h3Name)}},
				"xhttpSettings": map[string]any{"path": "/h3"}}},
			exitIP+":"+strconv.Itoa(originPort), udpListens(h3IP, port))
		s.far.startXray(t, "hy-exit-"+strconv.Itoa(port), map[string]any{"listen": hysteriaIP, "port": port, "protocol": "hysteria",
			"settings": map[string]any{"version": 2},
			"streamSettings": map[string]any{"method": "hysteria", "security": "tls",
				"tlsSettings":      map[string]any{"alpn": []any{"h3"}, "certificates": []any{s.far.certFiles(t, hyName)}},
				"hysteriaSettings": map[string]any{"version": 2, "auth": hyAuth}}},
			exitIP+":"+strconv.Itoa(originPort), udpListens(hysteriaIP, port))
		servers = append(servers, netip.AddrPortFrom(netip.MustParseAddr(h3IP), uint16(port)),
			netip.AddrPortFrom(netip.MustParseAddr(hysteriaIP), uint16(port)))
	}
	sessions := watchSessions(t, servers...) // h3 and hysteria before, then h3 and hysteria after
	cfg := func(port int) []*hubv1.XrayConfig {
		return withExits(map[int]string{2: xhttpH3Fragment(h3IP, port, h3Name, labUUID, s.far.ca.pin()),
			3: hysteriaFragment(hysteriaIP, port, hyName, hyAuth, s.far.ca.pin())})
	}
	k := newFault(t, "stateful", nodeConfig(cfg(exitPortBefore)))
	load := k.background(1, 4)
	old := k.holdStateful("x", stateAcct)

	// The idle ones say a byte every minute: the proxy and Xray end a connection silent for 600 s.
	var keeping sync.Mutex
	kept := old.echo
	stopKeep := every(time.Minute, func() {
		keeping.Lock()
		defer keeping.Unlock()
		echoes(kept)
	})
	t.Cleanup(stopKeep)

	time.Sleep(20 * time.Second)
	before := countFootprint(t)
	before.add(k.r, "before_")
	seen := sessions()
	k.r.add("before_sessions", strings.Trim(fmt.Sprint(seen), "[]"))
	k.r.check(seen[0] > 0 && seen[1] > 0 && seen[2] == 0 && seen[3] == 0, "before the change the servers see %v sessions", seen)

	slot := activeSlot()
	k.tn.mark(t)
	mark := load.mark()
	k.lab.hub.configure(nodeConfig(cfg(exitPortAfter)))
	switched := eventually(90*time.Second, 500*time.Millisecond, func() bool {
		s := activeSlot()
		return s != slot && active(slotUnit(s))
	})
	at := time.Now()
	if !switched {
		t.Fatal("no switch of the slot within 90 s of the change")
	}
	fresh := k.holdStateful("z", stateAcct+2)
	keeping.Lock()
	kept = slices.Concat(old.echo, fresh.echo)
	keeping.Unlock()
	time.Sleep(20 * time.Second)
	during := countFootprint(t)
	during.add(k.r, "during_")
	seen = sessions()
	k.r.add("during_sessions", strings.Trim(fmt.Sprint(seen), "[]"))
	k.r.check(during.procs == 2 && during.udp > before.udp && during.listen > before.listen,
		"during the drain: %d processes, %d UDP and %d listening sockets, so the counts see nothing", during.procs, during.udp, during.listen)
	k.r.check(seen[0] > 0 && seen[1] > 0 && seen[2] > 0 && seen[3] > 0, "during the drain the servers see %v sessions", seen)
	load.judge(k.r, "switch_load", mark)
	k.tn.report(t).judgeAs(k.r, "switch_tenant_", k.lab.baseline)

	// The router case runs inside the drain, with a line and a verdict of its own: what fails it
	// ends neither this case nor its line's verdict. The keep-alive waits for it: a byte sent into
	// the filter would be answered only after it, and be read as the answer of a later echo. The case
	// takes about a minute, well inside the 600 s after which a silent connection is ended.
	k.r.ownChecks = true
	func() {
		keeping.Lock()
		defer keeping.Unlock()
		filtered := newReport(t, faultPart, "router")
		filtered.ownChecks = true
		if k.routerFault(filtered) {
			filtered.done()
		}
	}()
	// The load's opens begun under the filter end first, so that the drain's window holds none.
	load.settle()
	// The download through the tenant's redirected site may still be backing off: a new set.
	k.tn.reopen(t)
	k.tn.mark(t)
	mark = load.mark()

	time.Sleep(9*time.Minute - time.Since(at))
	keeping.Lock()
	alive := echoes(old.echo)
	keeping.Unlock()
	k.r.add("old_alive_at_9min", fmt.Sprintf("%d/%d", alive, len(old.echo)))
	k.r.check(alive == len(old.echo) && old.running() == len(old.flows), "9 min into the drain %d of %d idle connections and %d of %d downloads live",
		alive, len(old.echo), old.running(), len(old.flows))
	load.judge(k.r, "drain_load", mark)
	k.tn.report(t).judgeAs(k.r, "drain_tenant_", k.lab.baseline)

	stopped := eventually(11*time.Minute-time.Since(at), time.Second, func() bool { return !active(slotUnit(slot)) })
	drain := time.Since(at)
	stopKeep()
	k.r.add("drain", drain.Round(time.Second))
	k.r.check(stopped && drain >= 9*time.Minute+50*time.Second && drain <= 10*time.Minute+45*time.Second,
		"the old slot stopped %v after the switch (stopped: %v), the drain is 10 min", drain, stopped)
	gone := ended(append(old.echo, old.downs...), 10*time.Second)
	// The downloads are read by follow; what ended reads of them is only that they end.
	k.r.add("old_ended", fmt.Sprintf("%d/%d", gone, len(old.echo)+len(old.downs)))
	k.r.check(gone == len(old.echo)+len(old.downs), "%d connections of the old slot outlived it", len(old.echo)+len(old.downs)-gone)
	// The tenant's window stays open over the end of the drain: what it opened after the switch is
	// not of the old slot, and finish holds it to that.
	time.Sleep(20 * time.Second)
	after := countFootprint(t)
	after.add(k.r, "after_")
	seen = sessions()
	k.r.add("after_sessions", strings.Trim(fmt.Sprint(seen), "[]"))
	k.r.check(after == before, "after the drain the counts are %+v, before the change %+v", after, before)
	k.r.check(seen[0] == 0 && seen[1] == 0 && seen[2] > 0 && seen[3] > 0, "after the drain the servers see %v sessions", seen)
	alive = echoes(fresh.echo)
	k.r.check(alive == len(fresh.echo) && fresh.running() == len(fresh.flows), "connections opened after the change did not live through the end of the drain")
	k.finish()
}

// routerFault drops TCP 80 and 443 to PROXY_IP in front of the node. DNS and the block answers go
// on; redirected sites do not open, and open again with nothing restarted once the filter is gone.
//
// It fails r and returns, and never ends the test, so that the drain it runs inside is still
// judged; it returns false when it did not run to its end.
//
// Mutations it catches: a dns whose answers depend on the proxy's port being reached; a unit that
// restarts or must be restarted to serve again.
func (k *kase) routerFault(r *report) bool {
	t := k.t
	const owner, other, visitor = 0, 1, 2
	blocked := blockName(owner)[0]
	site := fmt.Sprintf("r%d-0.l4.site.lab", visitor)
	if err := k.grantFrom(accountSrc(visitor), visitor, []string{site}); err != nil {
		r.check(false, "no Grant for the redirected site: %v", err)
		return false
	}
	answers := func(when string) {
		ip, err := k.askOnce(accountSrc(owner), owner, blocked)
		r.check(err == nil && ip == proxyIP, "%s: the Branded block is answered %q, %v", when, ip, err)
		// The same name from the same address for another account: that one is told 0.0.0.0, because
		// a page belongs to one account.
		ip, err = k.askOnce(accountSrc(owner), other, blocked)
		r.check(err == nil && ip == "0.0.0.0", "%s: the second account's block is answered %q, %v", when, ip, err)
	}
	opens := func(limit time.Duration) error {
		c, _, err := openProxied(k.lab.dialer, accountSrc(visitor), site, cmdClose, limit)
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	starved := k.lab.dialer.noWorker.Load()
	defer func() {
		n := k.lab.dialer.noWorker.Load() - starved
		r.add("lab_no_worker", n)
		r.check(n == 0, "the lab's own fault: %d dials found no worker of the lab's dialer in their time", n)
	}()
	pids := func() string {
		var out []string
		for _, u := range []string{unitAgent, unitDNS, unitProxy, unitBlock, unitXrayA, unitXrayB} {
			out = append(out, unitProp(u, "MainPID"))
		}
		return strings.Join(out, ",")
	}
	answers("before")
	if err := opens(5 * time.Second); err != nil {
		r.check(false, "the redirected site does not open before the filter: %v", err)
		return false
	}
	was := pids()

	const table = "ctrlzfilter"
	nft := func(args ...string) error {
		_, err := run("ip", append([]string{"netns", "exec", nsRouter, "nft"}, args...)...)
		return err
	}
	remove := func() { _ = nft("delete", "table", "inet", table) }
	defer remove()
	k.tn.mark(t)
	// `fwd` is a word of nft's own and cannot name a chain.
	for _, args := range [][]string{
		{"add", "table", "inet", table},
		{"add", "chain", "inet", table, "forward", "{ type filter hook forward priority 0 ; }"},
		{"add", "rule", "inet", table, "forward", "ip", "daddr", proxyIP, "tcp", "dport", "{ 80, 443 }", "drop"},
	} {
		if err := nft(args...); err != nil {
			r.check(false, "the filter on the router: %v", err)
			return false
		}
	}

	// The probe of another node (9.2): a connect to PROXY_IP:443, three rounds. A round is down only
	// when the connect timed out, which is what a filter does: a refusal, or a dial that the lab
	// never made, would pass for it.
	down := 0
	var other443 error
	for i := range 3 {
		if i > 0 {
			time.Sleep(5 * time.Second)
		}
		c, err := k.lab.dialer.dial(accountSrc(visitor), proxyIP+":443", 2*time.Second)
		switch {
		case err == nil:
			_ = c.Close()
		case connectTimedOut(err):
			down++
		default:
			other443 = err
		}
	}
	r.add("probe_rounds_down", down)
	r.check(down == 3, "%d of the 3 rounds through the filter ended in a connect timeout (else: %v)", down, other443)
	err := opens(3 * time.Second)
	r.check(connectTimedOut(err), "through the filter the redirected site ends with %v, not with a connect timeout (nil: it opens)", err)
	answers("filtered")

	remove()
	back := time.Now()
	open := eventually(5*time.Second, 200*time.Millisecond, func() bool { return opens(2*time.Second) == nil })
	r.add("open_after", time.Since(back))
	r.check(open, "no new connection works within 5 s of the filter going")
	k.tn.report(t).judgeDNS(r, "tenant_", k.lab.baseline)
	r.check(pids() == was, "a unit was restarted: %s became %s", was, pids())
	return true
}
