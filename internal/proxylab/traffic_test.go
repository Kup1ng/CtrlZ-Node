//go:build linux && ctrlz_xraylab

package proxylab

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Traffic that load and attacks share.

// openMany opens n proxied connections, width at once, and returns those that got their first
// byte, how many did not, and the first error, which holds no name.
func (k *kase) openMany(n, width int, f func(i int) (src, name string, cmd byte)) (conns []net.Conn, failed int, first error) {
	var mu sync.Mutex
	parallel(n, width, func(i int) {
		src, name, cmd := f(i)
		c, _, err := openProxied(k.lab.dialer, src, name, cmd, 10*time.Second)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			failed++
			if first == nil {
				first = err
			}
			return
		}
		conns = append(conns, c)
	})
	return conns, failed, first
}

func closeAll(conns []net.Conn) {
	for _, c := range conns {
		_ = c.Close()
	}
}

// serverCloses asks the site to close first and waits until the client has seen it.
func serverCloses(c net.Conn) {
	if _, err := c.Write([]byte{cmdClose}); err == nil {
		waitClosed(c, 5*time.Second)
	}
	_ = c.Close()
}

// The counters of grants-stats that count a connection or a Grant that was refused. The table's
// holder refusals are "refused_<reason>", the connection caps go by their own names, and what the
// proxy refused by itself comes as "px_<reason>".
var connRefusals = []string{"entry_open", "endpoint_open", "source_open", "node_open", "exit_open", "opened_rate",
	"block_endpoint", "block_node", "page_held", "wait_refused", "a_wait_cap"}

// refusals are the refusal counters that are not zero, as "name:count" for the line of a case.
func refusals(st map[string]uint64) string {
	var out []string
	for name, n := range st {
		if n != 0 && (strings.HasPrefix(name, "refused_") || strings.HasPrefix(name, "px_") || slices.Contains(connRefusals, name)) {
			out = append(out, fmt.Sprintf("%s:%d", name, n))
		}
	}
	slices.Sort(out)
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ",")
}

// The proxy sends its own counters to dns every 10 s.
const proxyStateEvery = 11 * time.Second

// settledStats reads grants-stats once the proxy's counters have arrived there.
func settledStats(t testing.TB) map[string]uint64 {
	t.Helper()
	time.Sleep(proxyStateEvery)
	return grantsStats(t)
}

// tenantOpen is what the normal tenant holds in open_proxy: its 200 and its download.
const tenantOpen = tenantConns + 1

// others is a counter less what the normal tenant holds of it.
func others(total uint64, tenantsOwn int) int { return max(int(total)-tenantsOwn, 0) }

// reading counts what connections deliver while they are read as fast as they give it.
type reading struct {
	bytes []atomic.Int64
	ended []atomic.Bool
	stop  atomic.Bool
	wg    sync.WaitGroup
}

func readAll(conns []net.Conn) *reading {
	r := &reading{bytes: make([]atomic.Int64, len(conns)), ended: make([]atomic.Bool, len(conns))}
	for i, c := range conns {
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			b := make([]byte, 32<<10)
			for !r.stop.Load() {
				n, err := c.Read(b)
				r.bytes[i].Add(int64(n))
				if err != nil {
					// An end that came before the case closed the connections.
					if !r.stop.Load() {
						r.ended[i].Store(true)
					}
					return
				}
			}
		}()
	}
	return r
}

// finish closes the connections and returns the total, the smallest share and how many ended on
// their own.
func (r *reading) finish(conns []net.Conn) (total, least int64, ended int) {
	r.stop.Store(true)
	closeAll(conns)
	r.wg.Wait()
	for i := range r.bytes {
		n := r.bytes[i].Load()
		total += n
		if i == 0 || n < least {
			least = n
		}
		if r.ended[i].Load() {
			ended++
		}
	}
	return total, least, ended
}
