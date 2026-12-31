//go:build linux && ctrlz_xraylab

package proxylab

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// What a node that did not come up says about itself. The runner is gone by the time anyone reads
// the log, so the test prints it while the node still stands. Nothing here is a secret of anyone:
// the node is the lab's, its journal holds alerts and no name, and of the key directory only the
// file names are read.

// whyNotUp is the state of the node after a bring-up that failed.
func (s *labState) whyNotUp(cfg *hubv1.NodeConfig) string {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }

	for _, u := range []string{unitAgent, unitDNS, unitProxy, unitBlock, unitXrayCtl, unitXrayA, unitXrayB, unitUnbound} {
		line("unit %s: %s/%s, restarts %s", u, unitProp(u, "ActiveState"), unitProp(u, "SubState"), unitProp(u, "NRestarts"))
	}

	hb := s.hub.heartbeat()
	if hb == nil {
		line("heartbeat: none on the newest stream")
	} else {
		line("heartbeat: catalog=%d listening=%v faults=%v", hb.GetCatalogVersion(), hb.GetProxy().GetListening(), hb.GetFaults())
		for _, c := range hb.GetXrayConfigs() {
			line("  config %x: %v healthy=%v latency=%dms %s", c.GetId(), c.GetState(), c.GetHealthy(), c.GetLatencyMs(), c.GetError())
		}
	}

	// The certificate of dns: what the agent keeps, and what a client gets.
	ents, err := os.ReadDir(filepath.Join(stateDir, "keys"))
	if err != nil {
		line("keys directory: %v", err)
	}
	for _, e := range ents {
		if i, err := e.Info(); err == nil {
			line("keys/%s %d bytes", e.Name(), i.Size())
		}
	}
	if d, err := dialDoT(s.dialer, tenantSrc, tenantEP, s.roots); err != nil {
		line("a DoT handshake with dns: %v", err)
	} else {
		d.close()
		line("a DoT handshake with dns works")
	}

	for _, u := range []string{unitAgent, unitDNS} {
		out, err := run("journalctl", "-u", u, "-n", "30", "--no-pager", "-o", "short-precise")
		if err != nil {
			line("journal of %s: %v", u, err)
			continue
		}
		line("== journal of %s\n%s", u, strings.TrimRight(out, "\n"))
	}
	return b.String()
}

// tlsExitReport tries the lab's TLS exit from outside the node, when cfg has it, so that a config
// that stays unhealthy is laid to the lab or to the node: the slot's Xray logs nothing. It asks
// with the host's trust store what the server shows, and then carries a probe through a second
// Xray of the pinned release with the very outbound of the config, which logs why it fails.
func tlsExitReport(t testing.TB, cfg *hubv1.NodeConfig) string {
	var fragment []byte
	for _, x := range cfg.XrayConfigs {
		if strings.Contains(string(x.FragmentJson), `"`+vlessIP+`"`) {
			fragment = x.FragmentJson
		}
	}
	if fragment == nil {
		return ""
	}
	var b strings.Builder
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "openssl", "s_client", "-brief", "-verify_return_error",
		"-verify_hostname", vlessName, "-servername", vlessName, "-connect", vlessIP+":443").CombinedOutput()
	fmt.Fprintf(&b, "== openssl to the TLS exit with the host's trust store (%v)\n%s\n", err, tail(string(out), 15))

	var frag struct {
		Outbounds []json.RawMessage `json:"outbounds"`
	}
	if err := json.Unmarshal(fragment, &frag); err != nil {
		fmt.Fprintf(&b, "the fragment does not parse: %v\n", err)
		return b.String()
	}
	const port = 18080
	conf, err := json.Marshal(map[string]any{
		"log":       map[string]any{"access": "none", "loglevel": "info"},
		"inbounds":  []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "socks"}},
		"outbounds": frag.Outbounds,
	})
	if err != nil {
		fmt.Fprintf(&b, "the control client: %v\n", err)
		return b.String()
	}
	path := filepath.Join(t.TempDir(), "control.json")
	if err := os.WriteFile(path, conf, 0o600); err != nil {
		fmt.Fprintf(&b, "the control client: %v\n", err)
		return b.String()
	}
	logf, err := os.Create(path + ".log")
	if err != nil {
		fmt.Fprintf(&b, "the control client: %v\n", err)
		return b.String()
	}
	defer logf.Close()
	cmd := exec.CommandContext(ctx, xrayBin, "run", "-c", path)
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(&b, "the control client: %v\n", err)
		return b.String()
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	eventually(10*time.Second, 100*time.Millisecond, func() bool {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	})
	code, err := run("curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "10", "--socks5-hostname", addr, probeURL)
	fmt.Fprintf(&b, "== a probe through a control client with the config's outbound: status %q (%v)\n", code, err)
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	said, _ := os.ReadFile(path + ".log")
	fmt.Fprintf(&b, "== the control client said\n%s\n", tail(string(said), 30))
	return b.String()
}

// establishedReport says where the sockets of the host and of the far side are, for a count that came
// out wrong: by the remote address and port, which in the lab name nothing but the lab.
func establishedReport(farPort int) string {
	var b strings.Builder
	for _, side := range []struct {
		name string
		cmd  []string
	}{
		{"host", []string{"ss", "-Htn", "state", "established"}},
		{"far side", []string{"ip", "netns", "exec", nsFar, "ss", "-Htn", "state", "established"}},
	} {
		out, err := run(side.cmd[0], side.cmd[1:]...)
		if err != nil {
			fmt.Fprintf(&b, "%s: %v\n", side.name, err)
			continue
		}
		peers, locals := map[string]int{}, 0
		for l := range strings.Lines(out) {
			f := strings.Fields(l)
			if len(f) < 4 {
				continue
			}
			peer := f[3]
			// The clients' ports would give a line a socket.
			if strings.HasSuffix(f[2], ":443") || strings.HasSuffix(f[2], ":"+strconv.Itoa(farPort)) {
				peer = "clients of " + f[2]
				locals++
			}
			peers[peer]++
		}
		fmt.Fprintf(&b, "%s, established by remote (%d accepted):\n", side.name, locals)
		for p, n := range peers {
			if n > 3 {
				fmt.Fprintf(&b, "  %s %d\n", p, n)
			}
		}
	}
	return b.String()
}
