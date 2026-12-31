//go:build linux && ctrlz_xraylab

package proxylab

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The far side of the lab: everything a node reaches. None of it keeps a list of what it was asked
// for, because a load run would fill memory with it and a list of targets is not something the lab
// needs; each part counts.

const (
	exitFirstPort = 2000
	exitPorts     = 64
	originPort    = 2999 // the site, reached without SOCKS: where the vless and xhttp servers send
	dohName       = "doh.slow.lab"
	vlessName     = "vless.lab"
	xhttpPort     = 8080
	labUUID       = "7c9e6679-7425-40de-944b-e07fc1f90ae7" // of the lab's own servers; guards nothing
	helloReplyLen = 64
)

// The command byte a client sends after the site's reply.
const (
	cmdIdle     = 'x' // hold the connection and say nothing
	cmdEcho     = 'p' // send back what arrives
	cmdPaced    = 'd' // 16 KiB every 100 ms until the client goes
	cmdFirehose = 'f' // as fast as the client takes it
	cmdClose    = 'c' // the server closes first
)

type siteStats struct {
	accepted atomic.Int64 // connections that reached a site
	active   atomic.Int64
	probes   atomic.Int64
	hellos   atomic.Int64 // ClientHellos that reached a site: a client's connection, never a probe
}

type farSide struct {
	site siteStats
	// byPort counts the connections each SOCKS exit holds now: one port is one config.
	byPort [exitPorts]atomic.Int64
	silent atomic.Int64 // connections the silent sink holds or held

	dohActive, dohPeak  atomic.Int64 // exchanges at the DoH server
	dohConns, dohConnPk atomic.Int64
	dohSlow             atomic.Int64 // names it has held for 8 s
	vlessCert, vlessKey string
	ca                  *authority // signs the certificates of the exits a case adds
	resolverQueries     atomic.Int64
	mu                  sync.Mutex
	closers             []io.Closer
}

// listen opens a TCP listener in the far namespace.
func (f *farSide) listen(t testing.TB, addr string) net.Listener {
	t.Helper()
	var ln net.Listener
	if err := inNS(nsFar, func() (err error) {
		lc := net.ListenConfig{}
		ln, err = lc.Listen(context.Background(), "tcp", addr)
		return err
	}); err != nil {
		t.Fatalf("listen %s in %s: %v", addr, nsFar, err)
	}
	f.mu.Lock()
	f.closers = append(f.closers, ln)
	f.mu.Unlock()
	return ln
}

func acceptAll(ln net.Listener, serve func(net.Conn)) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		go serve(c)
	}
}

func newFarSide(t testing.TB, labCA *authority) *farSide {
	t.Helper()
	f := &farSide{ca: labCA}
	f.startResolver(t)
	for p := range exitPorts {
		go acceptAll(f.listen(t, exitIP+":"+strconv.Itoa(exitFirstPort+p)), func(c net.Conn) {
			f.byPort[p].Add(1)
			defer f.byPort[p].Add(-1)
			f.serveSocks(c)
		})
	}
	go acceptAll(f.listen(t, exitIP+":"+strconv.Itoa(originPort)), func(c net.Conn) { f.serveSite(c, bufio.NewReaderSize(c, 512)) })
	go acceptAll(f.listen(t, sinkIP+":"+strconv.Itoa(originPort)), f.serveSilent)
	// The exit that the pending case makes swallow SYNs.
	go acceptAll(f.listen(t, deadIP+":"+strconv.Itoa(exitFirstPort)), f.serveSocks)
	f.startDoH(t, labCA)

	// Not t.TempDir: the far side outlives the test that happens to start it.
	dir, err := os.MkdirTemp("", "proxylab")
	if err != nil {
		t.Fatal(err)
	}
	l := labCA.issue(t, vlessName, []string{vlessName}, nil, serverAuth)
	f.vlessCert, f.vlessKey = filepath.Join(dir, "vless.crt"), filepath.Join(dir, "vless.key")
	for path, b := range map[string][]byte{f.vlessCert: l.certPEM, f.vlessKey: l.keyPEM} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// ---- the resolver

// startResolver answers every A question with the site's address and everything else with an
// empty NOERROR. It is the node's upstream.
func (f *farSide) startResolver(t testing.TB) {
	t.Helper()
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		f.resolverQueries.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		m.RecursionAvailable = true
		if len(q.Question) == 1 && q.Question[0].Qtype == dns.TypeA {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A: net.ParseIP(siteIP)}}
		}
		_ = w.WriteMsg(m)
	})
	var pc net.PacketConn
	if err := inNS(nsFar, func() (err error) {
		pc, err = net.ListenPacket("udp", resolverIP+":53")
		return err
	}); err != nil {
		t.Fatalf("the resolver cannot listen: %v", err)
	}
	udp := &dns.Server{PacketConn: pc, Handler: h}
	tcp := &dns.Server{Listener: f.listen(t, resolverIP+":53"), Handler: h}
	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()
}

// ---- the SOCKS exit

// serveSocks takes one CONNECT without authentication. A target that is the lab's DoH server is
// really dialled, as an exit would; every other target is the site itself, which is played here so
// that 20,000 connections do not need 20,000 more.
func (f *farSide) serveSocks(c net.Conn) {
	br := bufio.NewReaderSize(c, 512)
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 5 {
		_ = c.Close()
		return
	}
	if _, err := br.Discard(int(hdr[1])); err != nil {
		_ = c.Close()
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		_ = c.Close()
		return
	}
	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil || req[0] != 5 || req[1] != 1 {
		_ = c.Close()
		return
	}
	var ip net.IP
	var alen int
	switch req[3] {
	case 1:
		alen = 4
	case 4:
		alen = 16
	case 3:
		n, err := br.ReadByte()
		if err != nil {
			_ = c.Close()
			return
		}
		alen = int(n)
	default:
		_ = c.Close()
		return
	}
	addr := make([]byte, alen+2)
	if _, err := io.ReadFull(br, addr); err != nil {
		_ = c.Close()
		return
	}
	if req[3] == 1 {
		ip = net.IP(addr[:4])
	}
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = c.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	if ip != nil && ip.String() == dohIP {
		f.splice(c, br, net.JoinHostPort(dohIP, strconv.Itoa(int(binary.BigEndian.Uint16(addr[alen:])))))
		return
	}
	f.serveSite(c, br)
}

func (f *farSide) splice(c net.Conn, br *bufio.Reader, target string) {
	defer c.Close()
	var up net.Conn
	if err := inNS(nsFar, func() (err error) {
		up, err = net.DialTimeout("tcp", target, 5*time.Second)
		return err
	}); err != nil {
		return
	}
	defer up.Close()
	go func() {
		_, _ = io.Copy(up, br)
		_ = up.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(c, up)
}

// ---- the site

var chunk = make([]byte, 32<<10)

// serveSite answers the probes of 6.4 with 204, and a ClientHello with fixed bytes followed by
// what the command byte asks. The proxy forwards after the first byte and never judges TLS (5.2),
// so a real handshake here would only measure the lab.
func (f *farSide) serveSite(c net.Conn, br *bufio.Reader) {
	f.site.accepted.Add(1)
	f.site.active.Add(1)
	defer f.site.active.Add(-1)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] != 0x16 {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		f.site.probes.Add(1)
		status := "204 No Content"
		if req.URL.Path != "/generate_204" {
			status = "200 OK"
		}
		_, _ = io.WriteString(c, "HTTP/1.1 "+status+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	f.site.hellos.Add(1)
	var rh [5]byte
	if _, err := io.ReadFull(br, rh[:]); err != nil {
		return
	}
	if _, err := br.Discard(int(binary.BigEndian.Uint16(rh[3:]))); err != nil {
		return
	}
	reply := make([]byte, helloReplyLen)
	copy(reply, []byte{0x16, 0x03, 0x03, 0, helloReplyLen - 5})
	if _, err := c.Write(reply); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	cmd, err := br.ReadByte()
	if err != nil {
		return
	}
	switch cmd {
	case cmdClose:
		return
	case cmdEcho:
		_, _ = io.Copy(c, br)
	case cmdPaced, cmdFirehose:
		gone := make(chan struct{})
		go func() {
			_, _ = io.Copy(io.Discard, br)
			close(gone)
		}()
		for {
			n := len(chunk)
			if cmd == cmdPaced {
				n = 16 << 10
				select {
				case <-gone:
					return
				case <-time.After(100 * time.Millisecond):
				}
			}
			if _, err := c.Write(chunk[:n]); err != nil {
				return
			}
		}
	default:
		// Hold and discard. A 'c' later makes the server the side that closes first.
		var one [64]byte
		for {
			n, err := br.Read(one[:])
			if err != nil || bytes.IndexByte(one[:n], cmdClose) >= 0 {
				return
			}
		}
	}
}

// serveSilent is the exit that acknowledges and says nothing. A health probe is still answered, so
// that the config stays in use while its connections hang.
func (f *farSide) serveSilent(c net.Conn) {
	f.silent.Add(1)
	defer c.Close()
	br := bufio.NewReaderSize(c, 512)
	if first, err := br.Peek(4); err == nil && string(first) == "GET " {
		if _, err := http.ReadRequest(br); err == nil {
			_, _ = io.WriteString(c, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		}
		return
	}
	_, _ = io.Copy(io.Discard, br)
}

// ---- the DoH server

func peak(max *atomic.Int64, v int64) {
	for {
		old := max.Load()
		if v <= old || max.CompareAndSwap(old, v) {
			return
		}
	}
}

// startDoH serves the second upstream of slowdoh. Names under slow.lab are held for 8 s; the health
// probes, which are not under it, are answered at once, so the upstream stays healthy.
func (f *farSide) startDoH(t testing.TB, ca *authority) {
	t.Helper()
	l := ca.issue(t, dohName, []string{dohName}, []net.IP{net.ParseIP(dohIP)}, serverAuth)
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil {
			return
		}
		q := new(dns.Msg)
		if q.Unpack(body) != nil || len(q.Question) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		peak(&f.dohPeak, f.dohActive.Add(1))
		defer f.dohActive.Add(-1)
		if strings.HasSuffix(strings.ToLower(q.Question[0].Name), ".slow.lab.") {
			f.dohSlow.Add(1)
			select {
			case <-r.Context().Done():
				return
			case <-time.After(8 * time.Second):
			}
		}
		m := new(dns.Msg)
		m.SetReply(q)
		if q.Question[0].Qtype == dns.TypeA {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A: net.ParseIP(siteIP)}}
		}
		out, err := m.Pack()
		if err != nil {
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{l.tls}, MinVersion: tls.VersionTLS12},
		ConnState: func(_ net.Conn, s http.ConnState) {
			switch s {
			case http.StateNew:
				peak(&f.dohConnPk, f.dohConns.Add(1))
			case http.StateClosed, http.StateHijacked:
				f.dohConns.Add(-1)
			}
		}}
	ln := f.listen(t, dohIP+":443")
	go func() { _ = srv.ServeTLS(ln, "", "") }()
}

// ---- the real exits

// startXrayServer runs the pinned binary in the far namespace as a vless exit's server over TCP.
func (f *farSide) startXrayServer(t testing.TB, name, listen string, port int, stream map[string]any, to string) {
	t.Helper()
	f.startXray(t, name, map[string]any{"listen": listen, "port": port, "protocol": "vless",
		"settings":       map[string]any{"clients": []any{map[string]any{"id": labUUID}}, "decryption": "none"},
		"streamSettings": stream}, to, func() bool {
		return inNS(nsFar, func() error {
			c, err := net.DialTimeout("tcp", net.JoinHostPort(listen, strconv.Itoa(port)), time.Second)
			if err == nil {
				_ = c.Close()
			}
			return err
		}) == nil
	})
}

// udpListens says that a UDP socket of the far side is bound to ip:port.
func udpListens(ip string, port int) func() bool {
	return func() bool {
		out, err := run("ip", "netns", "exec", nsFar, "ss", "-Hlun", "src", net.JoinHostPort(ip, strconv.Itoa(port)))
		return err == nil && strings.TrimSpace(out) != ""
	}
}

// startXray runs the pinned binary in the far namespace with one inbound. Its freedom outbound
// sends whatever comes through to to, so the site behind it is the lab's. ready says when it serves.
func (f *farSide) startXray(t testing.TB, name string, inbound map[string]any, to string, ready func() bool) {
	t.Helper()
	cfg := map[string]any{
		// "info" says why a client was turned away (a TLS alert, a bad request); the tail of the
		// log is printed only for a case that failed.
		"log":      map[string]any{"access": "none", "loglevel": "info"},
		"inbounds": []any{inbound},
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{
			"redirect": to, "finalRules": []any{map[string]any{"action": "allow"}}}}},
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name+".json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	logf, err := os.Create(path + ".log")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", nsFar, xrayBin, "run", "-c", path)
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = logf.Close()
		if t.Failed() {
			if out, err := os.ReadFile(path + ".log"); err == nil {
				t.Logf("%s said:\n%s", name, tail(string(out), 40))
			}
		}
	})
	if !eventually(15*time.Second, 100*time.Millisecond, ready) {
		out, _ := os.ReadFile(path + ".log")
		t.Fatalf("%s does not listen:\n%s", name, tail(string(out), 20))
	}
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

// vlessFragment is an exit with TLS to the lab's vless server.
func vlessFragment() string {
	return `{"outbounds":[{"protocol":"vless","settings":{"address":"` + vlessIP + `","port":443,"id":"` + labUUID +
		`","encryption":"none"},"streamSettings":{"method":"raw","security":"tls","tlsSettings":{"serverName":"` + vlessName + `"}}}]}`
}

// xhttpFragment is an exit over xhttp without TLS, so the client speaks HTTP/1.1.
func xhttpFragment() string {
	return `{"outbounds":[{"protocol":"vless","settings":{"address":"` + xhttpIP + `","port":` + strconv.Itoa(xhttpPort) +
		`,"id":"` + labUUID + `","encryption":"none"},"streamSettings":{"method":"xhttp","security":"none","xhttpSettings":{"path":"/x"}}}]}`
}

// startVless starts the TLS exit; silent sends what it carries to the sink that never answers.
func (f *farSide) startVless(t testing.TB, silent bool) {
	t.Helper()
	to := exitIP + ":" + strconv.Itoa(originPort)
	if silent {
		to = sinkIP + ":" + strconv.Itoa(originPort)
	}
	f.startXrayServer(t, "vless-exit", vlessIP, 443, map[string]any{"method": "raw", "security": "tls",
		"tlsSettings": map[string]any{"certificates": []any{map[string]any{"certificateFile": f.vlessCert, "keyFile": f.vlessKey}}}}, to)
}

func (f *farSide) startXHTTP(t testing.TB) {
	t.Helper()
	f.startXrayServer(t, "xhttp-exit", xhttpIP, xhttpPort,
		map[string]any{"method": "xhttp", "xhttpSettings": map[string]any{"path": "/x"}}, exitIP+":"+strconv.Itoa(originPort))
}

// dropSYNs makes an address of the far side swallow every new connection, as a filtered
// destination does; the returned function ends it.
func dropSYNs(t testing.TB, ip string) func() {
	t.Helper()
	nft := func(args ...string) error {
		_, err := run("ip", append([]string{"netns", "exec", nsFar, "nft"}, args...)...)
		return err
	}
	for _, args := range [][]string{
		{"add", "table", "inet", "ctrlzlab"},
		{"add", "chain", "inet", "ctrlzlab", "in", "{ type filter hook input priority 0 ; }"},
		{"add", "rule", "inet", "ctrlzlab", "in", "ip", "daddr", ip, "tcp", "flags", "&", "(fin|syn|rst|ack)", "==", "syn", "drop"},
	} {
		if err := nft(args...); err != nil {
			t.Fatal(err)
		}
	}
	return func() { _ = nft("delete", "table", "inet", "ctrlzlab") }
}
