//go:build linux && ctrlz_xraylab

package proxylab

import (
	crand "crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/proxy"
)

// The lookup time of 15.7 is measured where the proxy measures it: on the real proxy.sock, by a
// process with the uid ctrlz-proxy, which is all dns admits there, while ctrlz-proxy is stopped.
// The program speaks the frames of 2.1 with the codec of the node, so no seam in dns is needed.

const envLookups = "CTRLZ_LAB_LOOKUPS" // accounts:names:rate:seconds

type lookupReport struct {
	Sent     int   `json:"sent"`
	Answered int   `json:"answered"`
	Proxy    int   `json:"proxy"` // verdicts of kind 1: the Grant was found
	P50us    int64 `json:"p50_us"`
	P90us    int64 `json:"p90_us"`
	P99us    int64 `json:"p99_us"`
	MaxUs    int64 `json:"max_us"`
	// The `source` asks sent between the lookups.
	SourceSent     int   `json:"source_sent"`
	SourceAnswered int   `json:"source_answered"`
	SourceP99us    int64 `json:"source_p99_us"`
	SourceMaxUs    int64 `json:"source_max_us"`
}

// sourceIDs keeps the ids of the `source` asks apart from those of the lookups.
const sourceIDs = 1 << 40

// grantName is the j-th name of account i in the grants case, and the location it redirects to.
func grantName(i, j int) string { return fmt.Sprintf("g%d.a%d.l%d.site.lab", j, i, 1+j%nLocations) }

func runLookups() error {
	f := strings.Split(os.Getenv(envLookups), ":")
	if len(f) != 4 {
		return fmt.Errorf("%s is not accounts:names:rate:seconds", envLookups)
	}
	var n [4]int
	for i := range f {
		v, err := strconv.Atoi(f[i])
		if err != nil || v <= 0 {
			return fmt.Errorf("%s: %q", envLookups, f[i])
		}
		n[i] = v
	}
	accounts, perAccount, rate, seconds := n[0], n[1], n[2], n[3]
	c, err := net.Dial("unix", proxy.LinkPath)
	if err != nil {
		return err
	}
	defer c.Close()
	var seed [8]byte
	_, _ = crand.Read(seed[:])
	var wmu sync.Mutex
	send := func(m *sock.LinkMsg) error {
		wmu.Lock()
		defer wmu.Unlock()
		return sock.LinkCodec.Write(c, m)
	}
	if err := send(&sock.LinkMsg{Type: sock.TLinkHello, Hello: &sock.LinkHello{Run: binary.BigEndian.Uint64(seed[:])}}); err != nil {
		return err
	}
	if err := send(&sock.LinkMsg{Type: sock.TLinkOpen, Open: &sock.LinkOpen{Items: []sock.OpenItem{}, Last: true}}); err != nil {
		return err
	}
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	for {
		m, err := sock.LinkCodec.Read(c)
		if err != nil {
			return fmt.Errorf("no config from dns: %w", err)
		}
		if m.Type == sock.TLinkConfig {
			break
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Duration(seconds+20) * time.Second))

	var mu sync.Mutex
	started, asked := map[uint64]time.Time{}, map[uint64]time.Time{}
	var times, asks latencies
	var rep lookupReport
	done := make(chan error, 2)
	// A place is given back at once, as a client that left would, but not by the loop that reads: a
	// write that waits there would be read as the time of the verdict behind it.
	gone := make(chan uint64, rate*seconds)
	go func() {
		for id := range gone {
			if err := send(&sock.LinkMsg{Type: sock.TLinkClosed, Closed: &sock.LinkClosed{IDs: []uint64{id}}}); err != nil {
				done <- err
				return
			}
		}
	}()
	go func() {
		for {
			m, err := sock.LinkCodec.Read(c)
			if err != nil {
				done <- err
				return
			}
			now := time.Now()
			if m.Type == sock.TLinkSourceKnown {
				mu.Lock()
				at, ok := asked[m.SourceKnown.ID]
				delete(asked, m.SourceKnown.ID)
				if ok {
					rep.SourceAnswered++
				}
				mu.Unlock()
				if ok {
					asks.add(now.Sub(at))
				}
				continue
			}
			if m.Type != sock.TLinkVerdict {
				continue
			}
			mu.Lock()
			at, ok := started[m.Verdict.ID]
			delete(started, m.Verdict.ID)
			if ok {
				rep.Answered++
				if m.Verdict.Kind == sock.VerdictProxy {
					rep.Proxy++
				}
			}
			left := len(started)
			sent := rep.Sent
			mu.Unlock()
			if ok {
				times.add(now.Sub(at))
				gone <- m.Verdict.ID
			}
			if sent == rate*seconds && left == 0 {
				done <- nil
				return
			}
		}
	}()

	pace := newPacer(rate)
	for k := range rate * seconds {
		pace.wait()
		// A large step spreads the lookups over the table instead of walking one shard.
		i := (k * 613) % (accounts * perAccount)
		acct, j := i%accounts, i/accounts
		name, err := names.FromString(grantName(acct, j))
		if err != nil {
			return err
		}
		src := netip.MustParseAddr(accountSrc(acct)).As4()
		id := uint64(k + 1)
		mu.Lock()
		started[id] = time.Now()
		rep.Sent++
		mu.Unlock()
		if err := send(&sock.LinkMsg{Type: sock.TLinkLookup, Lookup: &sock.LinkLookup{ID: id, Source: src[:], Name: name.Wire(), Port: 443}}); err != nil {
			return err
		}
		if k%10 == 5 {
			ask := sourceIDs + id
			mu.Lock()
			asked[ask] = time.Now()
			rep.SourceSent++
			mu.Unlock()
			if err := send(&sock.LinkMsg{Type: sock.TLinkSource, Source: &sock.LinkSource{ID: ask, Source: src[:]}}); err != nil {
				return err
			}
		}
	}
	select {
	case err := <-done:
		if err != nil {
			return err
		}
	case <-time.After(10 * time.Second):
		// Unanswered lookups are seen in the report.
	}
	mu.Lock()
	defer mu.Unlock()
	rep.P50us, rep.P99us = times.q(0.5).Microseconds(), times.q(0.99).Microseconds()
	rep.P90us, rep.MaxUs = times.q(0.9).Microseconds(), times.q(1).Microseconds()
	rep.SourceP99us, rep.SourceMaxUs = asks.q(0.99).Microseconds(), asks.q(1).Microseconds()
	out, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

// timeLookups runs the program above as ctrlz-proxy, at the priority of the normal tenant: it
// inherits the load's nice value otherwise, and its own wait for a processor would be read as the
// node's. nice runs first, as root, because a priority cannot be raised once the uid is gone.
func timeLookups(t testing.TB, accounts, perAccount, rate, seconds int) lookupReport {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	uid, gid := lookupIDs(t, "ctrlz-proxy", "ctrlz-proxy")
	_, link := lookupIDs(t, "ctrlz-proxy", "ctrlz-link")
	cmd := exec.Command("nice", "-n", "-10", "setpriv", "--reuid="+strconv.Itoa(uid), "--regid="+strconv.Itoa(gid),
		"--groups="+strconv.Itoa(link), self)
	cmd.Env = append(os.Environ(), envRole+"=lookups", fmt.Sprintf("%s=%d:%d:%d:%d", envLookups, accounts, perAccount, rate, seconds))
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("the lookups as ctrlz-proxy: %v", err)
	}
	var r lookupReport
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("the lookups as ctrlz-proxy said %q: %v", out, err)
	}
	return r
}
