//go:build ctrlz_xraylab

package xraylab

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// vlessUser is the one client of the lab's VLESS server. It names nobody anywhere else.
const vlessUser = "5783a3e7-e373-51cd-8642-c83782b807c5"

// VlessExit starts a location's exit that is itself the pinned Xray, and returns the config
// fragment that dials it: a VLESS server over plain TCP on loopback, whose freedom outbound sends
// whatever comes through to the local address to (the probes of the manager with it).
//
// Exit, the SOCKS server, passes a site's end on at once. A real exit server need not: this one has
// no policy of its own, so it waits the release's uplinkOnly of 1 s before it closes, as every Xray
// server does whose connection to the node is not plain TLS (REALITY, Vision, no security). A case
// about the end of a download has to be judged behind such a server too.
func VlessExit(t testing.TB, to string) string {
	t.Helper()
	bin := Binary(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	cfg, err := json.Marshal(map[string]any{
		"log": map[string]any{"access": "none", "loglevel": "warning"},
		"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings": map[string]any{"clients": []any{map[string]any{"id": vlessUser}}, "decryption": "none"}}},
		// The release refuses private targets to a vless inbound unless a rule of its own allows them.
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{
			"redirect": to, "finalRules": []any{map[string]any{"action": "allow"}}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "vless-exit.json")
	if err := os.WriteFile(file, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "run", "-c", file)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(ended)
	}()
	t.Cleanup(func() {
		cancel()
		<-ended
	})
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for deadline := time.Now().Add(10 * time.Second); !Dialable(addr); {
		select {
		case <-ended:
			t.Fatalf("the vless exit ended at its start:\n%s", out.String())
		case <-time.After(50 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			// Not out: the process still writes it.
			t.Fatal("the vless exit does not listen")
		}
	}
	return fmt.Sprintf(`{"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":%d,"id":%q,"encryption":"none"}}]}`,
		port, vlessUser)
}
