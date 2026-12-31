//go:build linux && ctrlz_xraylab

package proxylab

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// The block page's logo under slow readers (p4b-proxy 15.7), in two halves, because for an hour
// after ctrlz-dns starts a block verdict names no page (4.1: proxy.sock answers carry no page hash
// for MaxProxyTTL) and ctrlz-block then serves its small default page, which it has written before a
// reader takes a byte. Every case of the lab starts a fresh node, so no logo can come through proxy.
//
//   - Through proxy: the caps of kind 2, and another account still gets its page.
//   - On serve.sock itself, as ctrlz-proxy, with the frame that dns would have had proxy send after
//     that hour: ctrlz-block holding the largest logo for slow readers.
//
// What this leaves unmeasured: the memory of proxy while a logo passes through it.

// holdSpec is what the child is to hold on serve.sock.
type holdSpec struct {
	Conns    int    `json:"conns"`
	Accounts int    `json:"accounts"`
	Page     []byte `json:"page"` // the hash of the stored page with the logo
}

type holdReport struct {
	Who childInfo `json:"who"`
	// Warm says that ctrlz-block had the logo before the held connections asked for it.
	Warm   bool `json:"warm"`
	Opened int  `json:"opened"`
	// The page of an account that holds nothing, asked while the others are held.
	OtherStatus string `json:"other_status"`
	OtherBytes  int    `json:"other_bytes"`
	OtherMS     int64  `json:"other_ms"`
	OtherErr    string `json:"other_err,omitempty"`
}

// The child's own times, from its start: it asks the other account's page at holdAsk and lets go at
// holdEnd, past the 30 s a connection of ctrlz-block has and the parent's look at 45 s.
const (
	holdAsk = 10 * time.Second
	holdEnd = 52 * time.Second
)

// askPage sends what proxy sends for a block page on port 80: the frame and then the request.
func askPage(c net.Conn, account, ep int, name string, page []byte) error {
	f := &sock.ServeFrame{Name: name, Port: 80, Endpoint: id16(0xe0, ep), Account: id16(0xac, account),
		Source: []byte{11, 91, 0, 1}, PageHash: page}
	if err := sock.ServeCodec.Write(c, f); err != nil {
		return err
	}
	_, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", name)
	return err
}

// wholePage asks one page and reads all of it.
func wholePage(account, ep int, name string, page []byte) (status string, size int, err error) {
	c, err := net.DialTimeout("unix", "/run/ctrlz-block/serve.sock", 5*time.Second)
	if err != nil {
		return "", 0, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := askPage(c, account, ep, name, page); err != nil {
		return "", 0, err
	}
	b, err := io.ReadAll(c)
	status, _, _ = strings.Cut(string(b), "\r\n")
	return status, len(b), err
}

// runHoldPages is the child that runs as ctrlz-proxy, the only peer serve.sock admits.
func runHoldPages() error {
	var s holdSpec
	if err := json.Unmarshal([]byte(os.Getenv(envSpec)), &s); err != nil {
		return err
	}
	rep := holdReport{Who: whoAmI()}
	// ctrlz-block asks the agent for a page it does not hold and waits one second for it. Asked
	// once here, it is in its cache before the connections that are to be held arrive. Three tries
	// and no more: the child has a minute in all.
	for range 3 {
		_, size, err := wholePage(0, 0, blockName(0)[0], s.Page)
		if rep.Warm = err == nil && size > pageLogoSize; rep.Warm {
			break
		}
		time.Sleep(time.Second)
	}

	began := time.Now()
	var mu sync.Mutex
	var held []net.Conn
	parallel(s.Conns, 128, func(n int) {
		a := n % s.Accounts
		c, err := net.DialTimeout("unix", "/run/ctrlz-block/serve.sock", 5*time.Second)
		if err != nil {
			return
		}
		if err := askPage(c, a, a, blockName(a)[0], s.Page); err != nil {
			_ = c.Close()
			return
		}
		mu.Lock()
		held = append(held, c)
		mu.Unlock()
		// One byte a second, for as long as the child lives.
		go func() {
			var one [1]byte
			for {
				if _, err := c.Read(one[:]); err != nil {
					return
				}
				time.Sleep(time.Second)
			}
		}()
	})
	rep.Opened = len(held)

	time.Sleep(time.Until(began.Add(holdAsk)))
	asked := time.Now()
	status, size, err := wholePage(tenantEP, tenantEP, "own.blocked.lab", s.Page)
	rep.OtherStatus, rep.OtherBytes, rep.OtherMS = status, size, time.Since(asked).Milliseconds()
	if err != nil {
		rep.OtherErr = err.Error()
	}
	time.Sleep(time.Until(began.Add(holdEnd)))
	closeAll(held)
	return json.NewEncoder(os.Stdout).Encode(rep)
}

// holdLogo is the half on serve.sock.
func (k *kase) holdLogo(accounts int) {
	t := k.t
	t.Helper()
	// Room beside the 2,048 for the other account's page under the 2,112 of ctrlz-block.
	const conns = 2048
	hash := storetest.Hash(blockPageBlob(t))
	child := asAccount(t, "ctrlz-proxy", "holdpages")
	type answer struct {
		rep holdReport
		err error
	}
	done := make(chan answer, 1)
	began := time.Now()
	go func() {
		rep, err := childAnswer[holdReport](child, holdSpec{Conns: conns, Accounts: accounts, Page: hash[:]})
		done <- answer{rep, err}
	}()

	time.Sleep(time.Until(began.Add(15 * time.Second)))
	served := serveConns()
	k.r.add("logo_serving", served)
	k.r.check(served >= 500, "ctrlz-block holds %d connections with the logo unread: the attack did not arrive", served)

	time.Sleep(time.Until(began.Add(45 * time.Second)))
	left := serveConns()
	k.r.add("logo_serving_after_45s", left)
	k.r.check(left >= 0 && left <= 2, "ctrlz-block still holds %d connections 45 s after they were made: each has 30 s", left)

	a := <-done
	if a.err != nil {
		t.Fatal(a.err)
	}
	k.r.add("logo_opened", a.rep.Opened)
	k.r.check(a.rep.Warm, "ctrlz-block never served the stored logo to the first ask: the held connections had no logo to hold")
	k.r.add("logo_page", time.Duration(a.rep.OtherMS)*time.Millisecond)
	k.r.add("logo_page_kib", a.rep.OtherBytes>>10)
	k.r.check(a.rep.OtherErr == "" && strings.Contains(a.rep.OtherStatus, " 403 ") && a.rep.OtherBytes > pageLogoSize,
		"another account's page while the logo is held: %q, %d bytes, %s; want 403 with the logo within 5 s",
		a.rep.OtherStatus, a.rep.OtherBytes, a.rep.OtherErr)
}

// The block page read one byte a second, as many times as the caps of kind 2 hold: through proxy,
// where a place ends when ctrlz-block ends the connection, then on serve.sock with the largest logo;
// then the same with ctrlz-block stopped.
//
// Mutations it catches: the 30 s of a connection in ctrlz-block removed; a kind 2 connection that
// proxy keeps until its client ends it; a cap of kind 2 held so that one set of accounts keeps
// another from its block page; a stopped ctrlz-block that stalls the proxy or dns.
func TestAttackLogo(t *testing.T) {
	const accounts, per = blockAccounts, 40
	k := newCase(t, "attacks", "logo", nodeConfig(configSet(nLocations)))
	k.grantAccounts(0, accounts, blockName)
	own := k.dot(tenantSrc, tenantEP)
	k.grant(own, []string{"own.blocked.lab"})

	began := time.Now()
	answered, stop := k.slowPages(accounts, per)
	defer stop()
	time.Sleep(time.Until(began.Add(10 * time.Second)))
	n := answered.Load()
	k.r.add("block_answered", n)
	k.r.check(n >= 1500, "%d block connections have had a byte of their page: the attack did not arrive", n)
	// A figure: how many still count while their clients read, a byte a second.
	k.r.add("block_places", grantsStats(t)["open_block"])

	asked := time.Now()
	status, size, err := getBlockPage(k.lab.dialer, tenantSrc, "own.blocked.lab", 5*time.Second)
	k.r.add("own_page", time.Since(asked))
	k.r.add("own_page_bytes", size)
	k.r.check(err == nil && strings.Contains(status, " 403 "),
		"the tenant's own block page through proxy: %q, %d bytes, %v; want 403 within 5 s", status, size, err)

	// No client has closed. ctrlz-block gives a connection 30 s (10.2), and proxy ends the place
	// with it: run 2 of the lab still counted 1,832 here.
	time.Sleep(time.Until(began.Add(45 * time.Second)))
	left := grantsStats(t)["open_block"]
	k.r.add("block_places_after_45s", left)
	k.r.check(left <= 2, "%d block places are counted 45 s after the connections were opened: ctrlz-block ends each within 30 s", left)
	stop()

	k.holdLogo(accounts)

	if _, err := systemctl("stop", unitBlock); err != nil {
		t.Fatal(err)
	}
	k.tn.mark(t)
	_, again := k.slowPages(accounts, per)
	time.Sleep(20 * time.Second)
	again()
	k.tenantJudged()
	if _, err := systemctl("start", unitBlock); err != nil {
		t.Fatal(err)
	}
	k.mem.judge(k.r)
	k.r.done()
}
