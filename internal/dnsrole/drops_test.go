package dnsrole

import (
	"bytes"
	"context"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
)

// captureLog takes the standard logger for one test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	old := log.Writer()
	log.SetOutput(&b)
	t.Cleanup(func() { log.SetOutput(old) })
	return &b
}

// A datagram the role's listeners drop reaches the log, at the latest when the role
// ends. Catches the mutant n5-role-drops-counted-nowhere.
func TestADroppedDatagramIsInTheRolesLog(t *testing.T) {
	out := captureLog(t)
	root := t.TempDir()
	conf := filepath.Join(root, "agent.conf")
	if err := os.WriteFile(conf, []byte("dns_bind_ip=127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.LocalAddr().(*net.UDPAddr).Port
	_ = l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready, dropped, done := make(chan *listen.Server, 1), make(chan struct{}, 8), make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{Root: root, AgentConf: conf, SockPath: filepath.Join(root, "none.sock"),
			Ports:    listen.Ports{DNS: uint16(port), TLS: 1, HTTPS: 1},
			Observer: listen.Observer{Dropped: func(listen.Transport) { dropped <- struct{}{} }},
			OnReady:  func(s *listen.Server) { ready <- s }})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("the role ended: %v", err)
	}
	c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dropped:
	case <-time.After(5 * time.Second):
		t.Fatal("the datagram was not dropped, or the caller's own Observer was not asked")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if want := "1 UDP datagrams not answered since the last such line, 0 of them because the query path was full"; !strings.Contains(out.String(), want) {
		t.Fatalf("log %q, want %q", out.String(), want)
	}
}

// One line covers any number of drops, with the overload ones told apart; an idle
// interval writes nothing, and a short buffer is said once however often a socket
// is bound. Catches the mutants n5-drop-report-repeats and n5-short-udp-buffer-said-per-bind.
func TestDropCountsAreOneLineAndAShortBufferIsSaidOnce(t *testing.T) {
	out := captureLog(t)
	d := &drops{}
	o := d.observer(listen.Observer{})
	lines := func() []string {
		s := strings.TrimSpace(out.String())
		out.Reset()
		if s == "" {
			return nil
		}
		return strings.Split(s, "\n")
	}
	d.report()
	if got := lines(); got != nil {
		t.Fatalf("with nothing dropped: %q", got)
	}
	for range 1000 {
		o.Dropped(listen.UDP)
	}
	for range 3 {
		o.Dropped(listen.UDP)
		o.Overload(listen.UDP)
	}
	d.report()
	if got := lines(); len(got) != 1 || !strings.Contains(got[0], "1003 UDP datagrams") || !strings.Contains(got[0], "3 of them because") {
		t.Fatalf("first report: %q", got)
	}
	d.report()
	if got := lines(); got != nil {
		t.Fatalf("nothing new since the last line: %q", got)
	}
	o.Dropped(listen.UDP)
	d.report()
	if got := lines(); len(got) != 1 || !strings.Contains(got[0], " 1 UDP datagrams") || !strings.Contains(got[0], "0 of them because") {
		t.Fatalf("second report: %q", got)
	}
	o.ShortBuffer(listen.UDP, 208<<10, listen.UDPReadBuffer)
	o.ShortBuffer(listen.UDP, 208<<10, listen.UDPReadBuffer)
	if got := lines(); len(got) != 1 || !strings.Contains(got[0], "208 KiB and not 7168 KiB") {
		t.Fatalf("short buffer: %q", got)
	}
}
