//go:build linux && ctrlz_xraylab

package proxylab

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// The node's two resolvers. A lab whose node runs without them measures less than what ships, and
// their units send the log nowhere and their config does too, so what a dead one said has to be
// asked for while the host still stands.

var unboundSaid sync.Once

// unboundUp says whether both Unbounds run. The first time one does not, it prints why.
func unboundUp(t testing.TB) bool {
	t.Helper()
	up := eventually(10*time.Second, 500*time.Millisecond, func() bool { return active(unitUnbound) && active(unitUnboundFree) })
	if !up {
		unboundSaid.Do(func() { t.Log("an Unbound of the node does not run\n" + unboundReport()) })
	}
	return up
}

// unboundReport says what the host knows of why an Unbound does not run.
func unboundReport() string {
	var b strings.Builder
	cmd := func(name string, args ...string) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		fmt.Fprintf(&b, "== %s %s (%v)\n%s\n", name, strings.Join(args, " "), err, tail(string(out), 25))
	}
	cmd("ls", "-l", "/usr/share/dns")
	for _, u := range []string{unitUnbound, unitUnboundFree} {
		cmd("systemctl", "status", "--no-pager", "-n", "0", u)
		cmd("journalctl", "-u", u, "-n", "20", "--no-pager", "-o", "short-precise")
	}
	for _, name := range []string{"identified", "free"} {
		conf := etcDir + "/unbound/" + name + ".conf"
		cmd("unbound-checkconf", conf)
		// The same config in the foreground with its log on standard error, outside the unit: it
		// says what the start says, and if it starts here the unit's sandbox is what stops it.
		text, err := os.ReadFile(conf)
		if err != nil {
			fmt.Fprintf(&b, "%v\n", err)
			continue
		}
		loud := etcDir + "/unbound/lab-" + name + ".conf"
		if err := os.WriteFile(loud, []byte(strings.Replace(string(text), `logfile: "/dev/null"`, `logfile: ""`, 1)), 0o644); err != nil {
			fmt.Fprintf(&b, "%v\n", err)
			continue
		}
		cmd("timeout", "5", "unbound", "-d", "-c", loud)
		_ = os.Remove(loud)
	}
	cmd("journalctl", "-k", "--no-pager", "-n", "20", "--grep", `apparmor="DENIED"`)
	return b.String()
}
