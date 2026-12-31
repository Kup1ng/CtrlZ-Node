//go:build linux && ctrlz_xraylab

package proxylab

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// A restart of dns under the load of the case `one`, and a change of one config under the open
// connections of another.

// dns keeps no list of the open connections across a restart: proxy gives it back, with the tags.
//
// Mutations it catches: a proxy that closes what it holds when its link to dns drops; a proxy that
// still takes connections with no link; a dns that does not rebuild its table from the open list
// (open_proxy stays low); a Grant that outlives the process that made it; a dns that answers a
// redirected name with the site's own address before its proxy has reported to it (4.4); a proxy
// that is back only after that grace has ended.
func TestFaultDNSRestart(t *testing.T) {
	const accounts, per, location = 400, 48, 2
	k := newFault(t, "dnsrestart", nodeConfig(configSet(nLocations)))
	k.ownFlood() // 19,200 connections opened as fast as they go
	held := k.hold("o", 0, accounts, per, location)
	k.r.add("held_open", len(held))

	// Two names that are granted and used now: one is asked for again after the restart, one not.
	const acct = 500
	kept, again := fmt.Sprintf("q%d-0.l2.site.lab", acct), fmt.Sprintf("q%d-1.l2.site.lab", acct)
	k.grant(k.dot(accountSrc(acct), acct), []string{kept, again})
	connects := func(name string) bool {
		c, _, err := openProxied(k.lab.dialer, accountSrc(acct), name, cmdClose, 3*time.Second)
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	}
	for _, name := range []string{kept, again} {
		if !connects(name) {
			t.Fatalf("%s does not connect before the restart", name)
		}
	}
	load := k.background(1, 3, 4)
	time.Sleep(5 * time.Second)
	k.tn.report(t).judgeAs(k.r, "before_tenant_", k.lab.baseline)
	k.tn.mark(t)
	restarts := unitProp(unitDNS, "NRestarts")

	at := time.Now()
	if _, err := systemctl("kill", "-s", "KILL", unitDNS); err != nil {
		t.Fatal(err)
	}
	// The link ends with the process; systemd waits 2 s before it starts another.
	time.Sleep(500 * time.Millisecond)
	hellos, offered := k.lab.far.site.hellos.Load(), load.offered.Load()
	time.Sleep(1200 * time.Millisecond)
	arrived, tried := k.lab.far.site.hellos.Load()-hellos, load.offered.Load()-offered
	k.r.add("link_down_tried", tried)
	k.r.add("link_down_arrived", arrived)
	k.r.check(tried > 0, "no connection was tried while the link was down, so the exit side proves nothing")
	k.r.check(arrived == 0, "%d new connections reached the exit side while dns was away", arrived)

	var firstAnswer string
	served := eventually(15*time.Second, 200*time.Millisecond, func() bool {
		d, err := dialDoT(k.lab.dialer, accountSrc(acct+1), acct+1, k.lab.roots)
		if err != nil {
			return false
		}
		defer d.close()
		ip, _, err := d.ask(fmt.Sprintf("q%d-0.l2.site.lab", acct+1), time.Second)
		if err == nil {
			firstAnswer = ip.String()
		}
		return err == nil
	})
	away := time.Since(at)
	k.r.add("dns_away", away)
	if !served {
		t.Fatal("dns does not serve again")
	}
	k.r.add("first_answer", firstAnswer)
	// Until the proxy has linked to the new dns and listens again, a redirected name is answered
	// with the proxy's address all the same, for at most 5 s from the start of dns (p4b-proxy
	// 4.4). That stretch is watched beside the check of the open list, and the names are judged
	// after it.
	relinked := k.watchRelink(acct+1, fmt.Sprintf("q%d-1.l2.site.lab", acct+1), at)
	k.r.check(away <= 10*time.Second, "dns was away for %v, over 10 s", away)
	load.stop()
	// The one restart is the case's own; the memory judge holds every unit to no other.
	was, _ := strconv.Atoi(restarts)
	now := unitProp(unitDNS, "NRestarts")
	k.r.check(now == strconv.Itoa(was+1), "dns restarted %s times in all, %d before the kill", now, was)
	k.mem.restart[unitDNS] = now

	back := time.Now()
	var open, holds int
	told := eventually(15*time.Second, 500*time.Millisecond, func() bool {
		holds = ssCount("state", "established", "src", proxyIP+":443")
		open = int(grantsStats(t)["open_proxy"])
		return open >= len(held)*99/100 && holds > 0 && open >= holds*99/100 && open <= holds*101/100
	})
	k.r.add("open_proxy", open)
	k.r.add("proxy_holds", holds)
	k.r.add("open_told_after", time.Since(back))
	k.r.check(told, "open_proxy is %d where proxy holds %d, 15 s after dns is back", open, holds)

	// A proxy that does not listen refuses every name, so both checks below mean something only
	// once it listens and dns names it.
	seen := <-relinked
	// No answer may be the site's own address, from the first one dns gave, however late the
	// proxy is: one that comes back after the grace of 4.4 has ended shows exactly that fault.
	k.r.add("direct_answers", seen.direct)
	k.r.add("unanswered_in_watch", seen.failed)
	k.r.add("proxy_named_after_kill", seen.namedAfter)
	k.r.add("proxy_listening_after_kill", seen.listenAfter)
	k.r.check(seen.direct == 0 && firstAnswer == proxyIP,
		"dns gave the site's own address while the proxy was away (it listened %v after the kill, 0 = not seen): %d answers in the watch, the first one %s",
		seen.listenAfter, seen.direct, firstAnswer)
	k.r.check(seen.named, "15 s after dns is back it does not answer a redirected name with the proxy's address; the last answer: %s", seen.last)
	k.r.check(eventually(5*time.Second, 100*time.Millisecond, func() bool { return ssListening(proxyIP + ":443") }),
		"nothing listens on the proxy's port after dns is back")

	k.r.check(!connects(kept), "a name that was not asked again connects: its Grant outlived the restart")
	d := k.dot(accountSrc(acct), acct)
	if err := grantNames(d, []string{again}); err != nil {
		t.Fatalf("%v (the proxy listens: %v; refusals: %s)", err, ssListening(proxyIP+":443"), refusals(grantsStats(t)))
	}
	k.r.check(connects(again), "a name that is asked again does not connect (refusals: %s)", refusals(grantsStats(t)))

	k.tn.report(t).judgeHeld(k.r, "outage_tenant_")
	alive := echoes(held)
	k.r.add("held", fmt.Sprintf("%d/%d", alive, len(held)))
	k.r.check(alive == len(held), "%d of %d open connections did not live through the restart", len(held)-alive, len(held))
	k.tn.mark(t)
	time.Sleep(20 * time.Second)
	k.finish()
}

// relink is what dns answered from the moment it served again until its proxy listened.
type relink struct {
	direct, failed int    // answers with another address, and questions with no usable answer
	last           string // what the last of those was
	named          bool   // an answer carried the proxy's address
	// namedAfter is when the first such answer came and listenAfter when a listener on the
	// proxy's port was first seen, both since the kill; 0 when none was.
	namedAfter, listenAfter time.Duration
}

// watchRelink asks one redirected name of Endpoint ep 50 times a second, under the 100 a second a
// source may ask, until an answer has carried the proxy's address and its port has been listened
// on for a second, for at most 15 s. It goes on past the first such answer: in the grace of 4.4
// that one comes before the proxy listens, and what follows it is what must not turn direct.
func (k *kase) watchRelink(ep int, name string, killed time.Time) <-chan relink {
	out := make(chan relink, 1)
	began := time.Now()
	go func() {
		var s relink
		var d *dot
		defer func() {
			if d != nil {
				d.close()
			}
			out <- s
		}()
		for ; time.Since(began) < 15*time.Second; time.Sleep(20 * time.Millisecond) {
			if s.listenAfter == 0 && ssListening(proxyIP+":443") {
				s.listenAfter = time.Since(killed)
			}
			if s.named && s.listenAfter != 0 && time.Since(killed)-s.listenAfter >= time.Second {
				return
			}
			if d == nil || d.dead() {
				if d != nil {
					d.close()
				}
				var err error
				if d, err = dialDoT(k.lab.dialer, accountSrc(ep), ep, k.lab.roots); err != nil {
					s.failed++
					s.last = err.Error()
					continue
				}
			}
			ip, _, err := d.ask(name, time.Second)
			switch {
			case err != nil:
				s.failed++
			case ip.String() == proxyIP:
				if !s.named {
					s.named, s.namedAfter = true, time.Since(killed)
				}
				continue
			default:
				s.direct++
			}
			s.last = answerText(ip, err)
		}
	}()
	return out
}

// A change of one config is a change of that config: the others do not notice.
//
// Mutations it catches: a change that rebuilds or restarts the slot (B's connections, the PID); an
// edit that never reaches the running process; a removed config whose SOCKS address is not ended, so
// that its connections live on.
func TestFaultLiveEdit(t *testing.T) {
	const edited, newPort = 2, exitFirstPort + 40 // the index of location 3 in configSet
	k := newFault(t, "liveedit", nodeConfig(configSet(nLocations)))
	b := k.hold("e", 200, 20, 50, 2)
	a := k.hold("e", 220, 5, 10, 3)
	load := k.background(1, 2, 4)
	bID := id16(0x7c, 2)
	pids, mark := xrayPIDs(), load.mark()

	bad, samples := 0, 0
	watchB := func(d time.Duration) {
		bad, samples = 0, 0
		for until := time.Now().Add(d); time.Now().Before(until); time.Sleep(time.Second) {
			hb := k.lab.hub.heartbeat()
			samples++
			if ok, _ := configState(hb, bID); !ok || !locationUp(hb, 2) {
				bad++
			}
		}
	}
	judgeB := func(when string) {
		k.r.check(samples > 30 && bad == 0, "after the %s config B was not healthy in %d of %d looks", when, bad, samples)
		alive := echoes(b)
		k.r.add("b_after_"+when, fmt.Sprintf("%d/%d", alive, len(b)))
		k.r.check(alive == len(b), "after the %s of A, %d of the %d connections of B were cut", when, len(b)-alive, len(b))
		k.r.check(xrayPIDs() == pids, "after the %s the slot is another process: %s became %s", when, pids, xrayPIDs())
	}

	cfgs := configSet(nLocations)
	cfgs[edited] = xrayConfig(edited+1, uint32(edited+1), 1, socksFragment(newPort))
	at := time.Now()
	k.lab.hub.configure(nodeConfig(cfgs))
	moved := eventually(15*time.Second, 500*time.Millisecond, func() bool {
		c, _, err := openProxied(k.lab.dialer, accountSrc(220), "e220-0.l3.site.lab", cmdEcho, 3*time.Second)
		if err != nil {
			return false
		}
		// Kept: it is one of the connections that the delete must end.
		a = append(a, c)
		return k.lab.far.byPort[newPort-exitFirstPort].Load() > 0
	})
	t.Cleanup(func() { closeAll(a) })
	k.r.add("new_exit_after", time.Since(at))
	k.r.check(moved, "a new connection through A does not use the new exit within 15 s")
	watchB(time.Minute - time.Since(at))
	judgeB("edit")

	aliveA := echoes(a)
	k.r.add("a_before_delete", fmt.Sprintf("%d/%d", aliveA, len(a)))
	k.r.check(aliveA > 0, "no connection through A is open, so the delete has nothing to end")
	at = time.Now()
	k.lab.hub.configure(nodeConfig([]*hubv1.XrayConfig{cfgs[0], cfgs[1], cfgs[3]}))
	gone := ended(a, 10*time.Second)
	k.r.add("a_ended", fmt.Sprintf("%d/%d", gone, len(a)))
	k.r.check(gone == len(a), "%d of the %d connections through the deleted config are open after 10 s", len(a)-gone, len(a))
	watchB(time.Minute - time.Since(at))
	judgeB("delete")

	load.judge(k.r, "load", mark)
	k.finish()
}
