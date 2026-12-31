//go:build linux && ctrlz_xraylab

package proxylab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

// EnvLab is set by scripts/proxy-lab.sh after it has installed the node and made the namespaces.
// Without it every test skips, and the script treats a skip as a failure.
const EnvLab = "CTRLZ_PROXY_LAB"

// EnvTarget judges the two figures that only hardware of the target size can judge (p4b-proxy 15.7).
const EnvTarget = "CTRLZ_LAB_TARGET"

// The namespaces and addresses of the lab. scripts/proxy-lab.sh makes the links and the routes of
// these, so a change here is a change there. All of them are public-class, because xray_out and the
// public name rule of 5.2 refuse every other; no route leads out of the host.
const (
	nsClient = "ctrlz-c"
	nsRouter = "ctrlz-r"
	nsFar    = "ctrlz-f"

	dnsIP   = "11.90.1.1"
	proxyIP = "11.90.1.2"

	hubIP      = "11.92.0.10"
	exitIP     = "11.92.0.20"
	dohIP      = "11.92.0.30"
	vlessIP    = "11.92.0.31"
	xhttpIP    = "11.92.0.32"
	sinkIP     = "11.92.0.40"
	deadIP     = "11.92.0.41"
	wgIP       = "11.92.0.33"
	hysteriaIP = "11.92.0.34"
	h3IP       = "11.92.0.35"
	stuckIP    = "11.92.0.36" // the exit of the cases silent and stall
	resolverIP = "11.92.0.53"
	siteIP     = "11.92.0.80"
	farNet     = "11.92.0."

	zoneName    = "dns.example.net"
	nodeBin     = "/usr/local/bin/ctrlz-node"
	etcDir      = "/etc/ctrlz"
	stateDir    = "/var/lib/ctrlz"
	labCAFile   = "/usr/local/share/ca-certificates/ctrlz-proxylab.crt"
	xrayVersion = xraylab.Release
	xrayBin     = "/usr/local/lib/ctrlz/xray/" + xrayVersion + "/xray"
)

// inNS runs fn with the calling thread in the network namespace ns. A socket belongs to the
// namespace it was made in, so what fn opens stays there after the thread is back. It runs on a
// goroutine of its own: if the thread cannot be brought back, the goroutine ends while locked and
// the runtime ends the thread with it, so no other code ever runs in the wrong namespace.
func inNS(ns string, fn func() error) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		home, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			runtime.UnlockOSThread()
			done <- err
			return
		}
		defer home.Close()
		there, err := os.Open("/run/netns/" + ns)
		if err != nil {
			runtime.UnlockOSThread()
			done <- err
			return
		}
		defer there.Close()
		if err := unix.Setns(int(there.Fd()), unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			done <- fmt.Errorf("setns %s: %w", ns, err)
			return
		}
		ferr := fn()
		if err := unix.Setns(int(home.Fd()), unix.CLONE_NEWNET); err != nil {
			done <- errors.Join(ferr, fmt.Errorf("setns back: %w", err))
			return // still locked: the thread ends with this goroutine
		}
		runtime.UnlockOSThread()
		done <- ferr
	}()
	return <-done
}

// run runs a command with a limit and returns its standard output. The error carries what the
// command wrote to standard error; no command of the lab takes a secret as an argument.
func run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var out, errb bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// eventually polls f until it holds or the time is up.
func eventually(d time.Duration, every time.Duration, f func() bool) bool {
	deadline := time.Now().Add(d)
	for {
		if f() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(every)
	}
}
