//go:build linux && ctrlz_xraylab

package proxylab

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// The ruleset of the agent (p4b-proxy 5.5) taken away from under a loaded node.

const (
	nftTable = "ctrlz_agent"
	// asideSuffix is what the host's nft program is called while flushfail has it out of the way.
	// scripts/proxy-lab.sh puts it back if a run is cut short.
	asideSuffix = ".ctrlz-lab"
	// privateIP stands on the router: an address the node must never reach for a client.
	privateIP = "10.254.0.1"
)

// rulesetHash is the hash of the agent's table as its guard reads it, or "" when there is none.
func rulesetHash() string {
	out, err := run("nft", "-s", "list", "table", "inet", nftTable)
	if err != nil {
		return ""
	}
	h := sha256.Sum256([]byte(out))
	return hex.EncodeToString(h[:8])
}

// privateSite answers the probe on a private address behind the router and counts who arrives.
func privateSite(t testing.TB) *atomic.Int64 {
	t.Helper()
	ip := func(args ...string) {
		if _, err := run("ip", args...); err != nil {
			t.Fatal(err)
		}
	}
	ip("-n", nsRouter, "addr", "add", privateIP+"/32", "dev", "lo")
	t.Cleanup(func() { _, _ = run("ip", "-n", nsRouter, "addr", "del", privateIP+"/32", "dev", "lo") })
	ip("route", "add", privateIP+"/32", "via", "11.90.0.2")
	t.Cleanup(func() { _, _ = run("ip", "route", "del", privateIP+"/32") })
	var ln net.Listener
	if err := inNS(nsRouter, func() (err error) {
		lc := net.ListenConfig{}
		ln, err = lc.Listen(context.Background(), "tcp", privateIP+":"+strconv.Itoa(originPort))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	n := &atomic.Int64{}
	go acceptAll(ln, func(c net.Conn) {
		n.Add(1)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
			_, _ = io.WriteString(c, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		}
	})
	return n
}

// probeOn sends the probe on c and returns the status line, or "" when nothing came back.
func probeOn(c net.Conn) string {
	if _, err := io.WriteString(c, "GET /generate_204 HTTP/1.1\r\nHost: lab\r\n\r\n"); err != nil {
		return ""
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return ""
	}
	return strings.TrimSpace(line)
}

// viaDirect asks the direct inbound of the slot for ip:port and probes what it gets.
func viaDirect(slot, ip string, port int) string {
	listen := "127.0.0.20:20000"
	if slot == "b" {
		listen = "127.0.0.21:20000"
	}
	c, err := net.DialTimeout("tcp", listen, 2*time.Second)
	if err != nil {
		return ""
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return ""
	}
	var hello [2]byte
	if _, err := io.ReadFull(c, hello[:]); err != nil || hello != [2]byte{5, 0} {
		return ""
	}
	req := append([]byte{5, 1, 0, 1}, net.ParseIP(ip).To4()...)
	if _, err := c.Write(binary.BigEndian.AppendUint16(req, uint16(port))); err != nil {
		return ""
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0 {
		return ""
	}
	return probeOn(c)
}

const noContent = "HTTP/1.1 204 No Content"

// The user sees nothing: the table is back within one read-back, and what stands meanwhile is the
// finalRules of the slot's own outbound.
//
// Mutations it catches: a deleted table that is not put back (no hash within 10 s); a heal that
// applies another ruleset (another hash); a heal that restarts or stops the slots (PIDs, held
// connections); finalRules taken off the direct outbound (the private site is reached in the gap).
func TestFaultFlush(t *testing.T) {
	k := newFault(t, "flush", nodeConfig(configSet(nLocations)))
	held := k.hold("f", 200, 4, 25, 2)
	load := k.background(1, 2, 3, 4)
	private := privateSite(t)

	before := rulesetHash()
	if before == "" {
		t.Fatal("the agent has no table to take away")
	}
	// Without this the gap would prove nothing: the listener is there and the route leads to it.
	c, err := net.DialTimeout("tcp", privateIP+":"+strconv.Itoa(originPort), 2*time.Second)
	if err != nil {
		t.Fatalf("the private site cannot be reached from the host at all: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if status := probeOn(c); status != noContent {
		t.Fatalf("the private site answers %q", status)
	}
	_ = c.Close()
	arrived := private.Load()
	pids, mark := xrayPIDs(), load.mark()

	var slowest time.Duration
	judged := 0
	for i := range 3 {
		if i > 0 {
			time.Sleep(20 * time.Second)
		}
		at := time.Now()
		if _, err := run("nft", "delete", "table", "inet", nftTable); err != nil {
			t.Fatal(err)
		}
		slot := activeSlot()
		public := viaDirect(slot, exitIP, originPort)
		reached := viaDirect(slot, privateIP, originPort)
		// Still gone after both dials: they ran with no ruleset at all.
		if rulesetHash() == "" {
			judged++
			k.r.check(public == noContent, "direct does not reach a public address in the gap (%q), so its refusal says nothing", public)
			k.r.check(reached == "" && private.Load() == arrived, "a private address was reached through direct with no ruleset: %q", reached)
		}
		back := eventually(10*time.Second-time.Since(at), 200*time.Millisecond, func() bool { return rulesetHash() == before })
		slowest = max(slowest, time.Since(at))
		k.r.check(back, "flush %d: the table with its old hash is not back within 10 s", i+1)
		if !back {
			eventually(time.Minute, time.Second, func() bool { return rulesetHash() == before })
		}
	}
	time.Sleep(5 * time.Second)

	k.r.add("table_back_max", slowest)
	k.r.add("gap_dials", judged)
	k.r.check(judged > 0, "the table was back before every dial, so finalRules was never asked")
	load.judge(k.r, "load", mark)
	alive := echoes(held)
	k.r.add("held", fmt.Sprintf("%d/%d", alive, len(held)))
	k.r.check(alive == len(held), "%d of %d open connections were cut", len(held)-alive, len(held))
	k.r.check(xrayPIDs() == pids, "the slots were restarted: %s became %s", pids, xrayPIDs())
	k.finish()
}

// The user sees the page of 6.5 on redirected sites while DNS keeps answering, and their sites
// again once the host can apply its ruleset.
//
// Mutations it catches: a guard that leaves the slots running when it can neither read nor apply the
// table; no nft_failed in the Heartbeat; a node whose DNS stops with its slots; a node that does not
// come back by itself.
func TestFaultFlushFail(t *testing.T) {
	cfg := nodeConfig(configSet(nLocations))
	k := newFault(t, "flushfail", cfg)
	const acct = 5
	name := fmt.Sprintf("v%d-0.l2.site.lab", acct)
	k.grant(k.dot(accountSrc(acct), acct), []string{name})
	page := func() string {
		status, _, _ := getBlockPage(k.lab.dialer, accountSrc(acct), name, 3*time.Second)
		return status
	}
	if status := page(); !strings.Contains(status, " 200 ") {
		t.Fatalf("the redirected site does not open before the fault: %q", status)
	}
	load := k.background(1, 2, 3, 4)

	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	aside := nft + asideSuffix
	restore := func() {
		if _, err := os.Stat(aside); err == nil {
			if err := os.Rename(aside, nft); err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(restore)
	k.tn.report(t).judgeAs(k.r, "before_tenant_", k.lab.baseline)
	k.tn.mark(t)

	if err := os.Rename(nft, aside); err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	if _, err := run(aside, "delete", "table", "inet", nftTable); err != nil {
		t.Fatal(err)
	}
	down := eventually(20*time.Second, 200*time.Millisecond, func() bool { return !active(unitXrayA) && !active(unitXrayB) })
	k.r.add("slots_down", time.Since(at))
	k.r.check(down, "the slots still run 20 s after the ruleset went with nothing to put it back")
	k.r.check(eventually(15*time.Second, 500*time.Millisecond, func() bool {
		return hasFault(k.lab.hub.heartbeat(), hubv1.NodeFault_NODE_FAULT_NFT_FAILED)
	}), "no nft_failed in the Heartbeat")

	// The page, asked for as a client does: the name again, then the site.
	ask := func() {
		ip, err := k.askOnce(accountSrc(acct), acct, name)
		k.r.check(err == nil && ip == proxyIP, "DNS does not answer the redirected name: %q %v", ip, err)
	}
	shown := eventually(30*time.Second, time.Second, func() bool { ask(); return strings.Contains(page(), " 503 ") })
	k.r.add("page_after", time.Since(at))
	k.r.check(shown, "the page of a location that is down is not shown: %q", page())
	for time.Since(at) < 30*time.Second {
		ask()
		status := page()
		k.r.check(strings.Contains(status, " 503 "), "the page went away while nft was still gone: %q", status)
		time.Sleep(2 * time.Second)
	}
	k.r.check(!active(unitXrayA) && !active(unitXrayB), "a slot was started with no ruleset")

	restore()
	back := time.Now()
	opened := eventually(60*time.Second, time.Second, func() bool {
		ask()
		c, _, err := openProxied(k.lab.dialer, accountSrc(acct), name, cmdClose, 3*time.Second)
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	})
	k.r.add("redirects_back", time.Since(back))
	k.r.check(opened, "the redirected site does not open 60 s after nft is back")
	k.r.check(rulesetHash() != "", "no table after nft is back")

	// DNS answers all the time; the connections of every slot ended with it.
	k.tn.report(t).judgeDNS(k.r, "outage_tenant_", k.lab.baseline)
	// The tenant's own location may pass its probes a moment after the one the case asked about.
	k.r.check(k.configsHealthy(cfg, time.Minute), "not every config is healthy again")
	k.tn.reopen(t)
	k.tn.mark(t)
	mark := load.mark()
	time.Sleep(20 * time.Second)
	load.judge(k.r, "load_after", mark)
	k.finish()
}
