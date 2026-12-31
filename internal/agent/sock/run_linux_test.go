//go:build linux

package sock

import (
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

const runHelperEnv = "CTRLZ_SOCK_RUN_HELPER"

// TestRunHelperProcess is not a test: it is the second process of TestEachDNSProcessHasItsOwnRun,
// which connects and holds the connection until the server closes it.
func TestRunHelperProcess(t *testing.T) {
	path := os.Getenv(runHelperEnv)
	if path == "" {
		return // run by itself, as any run of the package does; a skip would have to be on the CI's list of expected ones
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.Copy(io.Discard, c)
}

// The run is the process's, on a real kernel: one process that connects again keeps it, which is
// what a restart of the agent looks like from the other side, and another process has another one,
// which is a restart of dns. It fails when a run is counted for each connection, and when the run
// does not tell two processes apart.
func TestEachDNSProcessHasItsOwnRun(t *testing.T) {
	runs := make(chan [16]byte, 8)
	s := startServer(t, ServerConfig{H: Handlers{DNSRun: func(run [16]byte) { runs <- run }}})
	next := func(what string) [16]byte {
		t.Helper()
		select {
		case r := <-runs:
			return r
		case <-time.After(10 * time.Second):
			t.Fatalf("no run for %s", what)
			return [16]byte{}
		}
	}
	dial(t, s.cfg.Path)
	first := next("the first connection")
	dial(t, s.cfg.Path)
	if again := next("the second connection"); again != first || first == ([16]byte{}) {
		t.Fatalf("one process, two connections: %x and %x", first, again)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestRunHelperProcess$")
	cmd.Env = append(os.Environ(), runHelperEnv+"="+s.cfg.Path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close() // ends the helper's read
		_ = cmd.Wait()
	})
	if other := next("the other process"); other == first {
		t.Fatalf("two processes, one run: %x", other)
	}
}
