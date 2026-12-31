//go:build ctrlz_xraylab && linux

package xray_test

// Exits given by name, with the host's resolver shut to the uid of the slots (p4b-proxy 7.4, 15.14; XCB-1 and
// XCB-2). On a node the guard of 5.5 lets ctrlz-xray reach the identified Unbound over TCP and drops what it
// sends to a local resolver, so a dial that asks the host never comes up, and with a public resolver there the
// exit's name leaves in clear. Which dial asks whom is decided inside the pinned binary, so the rendered text
// alone proves nothing: here the packaged unit runs it as its own uid, a second process of the same binary is
// the server of both exits, and nftables drops and counts port 53 for that uid. The rig's resolver listens on
// another port, so only the built-in DNS client reaches a resolver at all.
//
// scripts/xray-systemd-lab.sh prepares the host, installs nft and removes the table.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/xray"
	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

const (
	// dnsTable is the lab's own table; the script deletes it on exit too.
	dnsTable = "ctrlz_xraylab"
	// wgName and dlName are known to the rig's resolver alone.
	wgName = "wg.exit.lab"
	dlName = "dl.exit.lab"
	// behindExit is what the probes ask for. An address and not a name: a wireguard outbound resolves a
	// target's name inside its tunnel, which is not what this lab is about.
	behindExit = "http://192.0.2.9/"
	// controlAddr is where the control process listens, beside the slots' 127.0.0.20 and .21.
	controlAddr = "127.0.0.22"
)

// behind is the server behind the exits: it answers the probes and records their paths.
type behind struct {
	addr string
	mu   sync.Mutex
	seen []string
}

func newBehind(t *testing.T) *behind {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &behind{addr: ln.Addr().String()}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.seen = append(b.seen, r.URL.Path)
		b.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return b
}

func (b *behind) saw(path string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Contains(b.seen, path)
}

// tunnelNames stands where 1.1.1.1 does for a wireguard exit: the exits' server sends it what comes out
// of the tunnel to UDP port 53. It records which types were asked of each name.
type tunnelNames struct {
	addr string
	mu   sync.Mutex
	got  map[string][]uint16
}

func newTunnelNames(t *testing.T) *tunnelNames {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	n := &tunnelNames{addr: pc.LocalAddr().String(), got: map[string][]uint16{}}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: n, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return n
}

// ServeDNS implements dns.Handler: an A for every name and, so that a node that asks has something to
// dial, an AAAA too.
func (n *tunnelNames) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(q)
	m.RecursionAvailable = true
	if len(q.Question) == 1 {
		name, qtype := q.Question[0].Name, q.Question[0].Qtype
		n.mu.Lock()
		n.got[strings.ToLower(name)] = append(n.got[strings.ToLower(name)], qtype)
		n.mu.Unlock()
		h := dns.RR_Header{Name: name, Rrtype: qtype, Class: dns.ClassINET, Ttl: 1}
		switch qtype {
		case dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{Hdr: h, A: net.ParseIP("192.0.2.9").To4()})
		case dns.TypeAAAA:
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::9")})
		}
	}
	_ = w.WriteMsg(m)
}

func (n *tunnelNames) asked(name string) []uint16 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.got[dns.Fqdn(name)])
}

// wgKey is a key pair made for this run.
func wgKey(t *testing.T) (private, public string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func freePort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// startXray runs the pinned binary on a configuration until the test ends, as cred when it is given, and
// returns once something listens at up.
func startXray(t *testing.T, name, bin string, config any, cred *syscall.Credential, up string) {
	t.Helper()
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	// Not t.TempDir: its parents are closed to other users, and the control runs as ctrlz-xray.
	dir, err := os.MkdirTemp("", "xn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "config.json")
	if err := os.WriteFile(file, data, 0o644); err != nil { // keys of this run, of no server but the lab's
		t.Fatal(err)
	}
	var out bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "run", "-c", file)
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("%s: %v", name, err)
	}
	ended := make(chan struct{})
	go func() { _ = cmd.Wait(); close(ended) }()
	t.Cleanup(func() {
		cancel()
		<-ended
		if t.Failed() {
			t.Logf("%s said: %s", name, out.String())
		}
	})
	for end := time.Now().Add(20 * time.Second); !xraylab.Dialable(up); time.Sleep(50 * time.Millisecond) {
		select {
		case <-ended:
			t.Fatalf("%s ended at its start: %s", name, out.String())
		default:
		}
		if time.Now().After(end) {
			t.Fatalf("%s does not listen at %s", name, up)
		}
	}
}

func nft(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("nft", args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("nft %v: %v: %s", args, err, out)
	}
	return string(out)
}

var packetsRE = regexp.MustCompile(`packets (\d+)`)

// hostLookups is how many packets to port 53 the slots' uid has tried to send.
func hostLookups(t *testing.T) int {
	t.Helper()
	out := nft(t, "", "list", "counter", "inet", dnsTable, "dns53")
	m := packetsRE.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no count in %q", out)
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// withoutSockopts is the slot's configuration as it was rendered before XCB-1 and XCB-2, moved aside: no
// sockopt on the wireguard outbound or on a downloadSettings, no API socket, and inbounds on an address the
// slots do not use. It reports how many sockopts it took out.
func withoutSockopts(t *testing.T, slot string) (map[string]any, int) {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal([]byte(slot), &cfg); err != nil {
		t.Fatalf("the slot's file: %v", err)
	}
	delete(cfg, "api")
	inbounds, _ := cfg["inbounds"].([]any)
	for _, in := range inbounds {
		in.(map[string]any)["listen"] = controlAddr
	}
	taken := 0
	take := func(stream any) {
		if m, ok := stream.(map[string]any); ok && m["sockopt"] != nil {
			delete(m, "sockopt")
			taken++
		}
	}
	outbounds, _ := cfg["outbounds"].([]any)
	for _, o := range outbounds {
		m := o.(map[string]any)
		ss, _ := m["streamSettings"].(map[string]any)
		if m["protocol"] == "wireguard" {
			take(ss)
		}
		if x, ok := ss["xhttpSettings"].(map[string]any); ok {
			take(x["downloadSettings"])
		}
	}
	return cfg, taken
}

// A wireguard exit and an xhttp exit whose download half has a server of its own, both named, come up and
// carry a connection while the slots' uid cannot ask the host's resolver; the same two without the sockopt the
// renderer adds do not, and try the host's resolver.
//
// Mutations: wireguard left without a sockopt; downloadSettings left without one. Each leaves its exit
// unhealthy here and moves the counter.
func TestSystemdLabExitsGivenByNameNeedNoHostResolver(t *testing.T) {
	l := newSystemdLab(t)
	bin := xraylab.Binary(t)
	res := xraylab.NewResolver(t)
	loopback := netip.MustParseAddr("127.0.0.1")
	res.Set(wgName, loopback)
	res.Set(dlName, loopback)
	target := newBehind(t)
	names := newTunnelNames(t)

	// The server of both exits. Its freedom outbound sends whatever comes out of them to the target; the
	// allow rule comes before the release's own rule against private targets for these inbounds.
	const uuid = "5783a3e7-e373-51cd-8642-c83782b807c5"
	serverPrivate, serverPublic := wgKey(t)
	clientPrivate, clientPublic := wgKey(t)
	wgPort, xhttpPort := freePort(t, "udp"), freePort(t, "tcp")
	startXray(t, "the exits' server", bin, map[string]any{
		"log": map[string]any{"access": "none", "loglevel": "warning"},
		"inbounds": []any{
			map[string]any{"listen": "127.0.0.1", "port": wgPort, "protocol": "wireguard", "settings": map[string]any{
				"secretKey": serverPrivate,
				"peers":     []any{map[string]any{"publicKey": clientPublic, "allowedIPs": []string{"10.9.0.2/32"}}},
			}},
			map[string]any{"listen": "127.0.0.1", "port": xhttpPort, "protocol": "vless", "settings": map[string]any{
				"clients": []any{map[string]any{"id": uuid}}, "decryption": "none",
			}, "streamSettings": map[string]any{"method": "xhttp", "xhttpSettings": map[string]any{"path": "/ctrlz"}}},
		},
		"outbounds": []any{
			map[string]any{"protocol": "freedom", "settings": map[string]any{
				"redirect": target.addr, "finalRules": []any{map[string]any{"action": "allow"}},
			}},
			map[string]any{"tag": "names", "protocol": "freedom", "settings": map[string]any{
				"redirect": names.addr, "finalRules": []any{map[string]any{"action": "allow"}},
			}},
		},
		"routing": map[string]any{"rules": []any{map[string]any{"network": "udp", "port": "53", "outboundTag": "names"}}},
	}, nil, net.JoinHostPort("127.0.0.1", strconv.Itoa(xhttpPort)))

	slots, err := user.Lookup("ctrlz-xray")
	if err != nil {
		t.Fatal(err)
	}
	uid, err := strconv.ParseUint(slots.Uid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	gid, err := strconv.ParseUint(slots.Gid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	nft(t, fmt.Sprintf(`table inet %[1]s {
	counter dns53 {
	}
	chain out {
		type filter hook output priority filter; policy accept;
		meta skuid %[2]d udp dport 53 counter name "dns53" drop
		meta skuid %[2]d tcp dport 53 counter name "dns53" drop
	}
}
`, dnsTable, uid), "-f", "-")
	t.Cleanup(func() { nft(t, "", "delete", "table", "inet", dnsTable) })

	wg := fmt.Sprintf(`{"outbounds":[{"protocol":"wireguard","settings":{"secretKey":%q,"address":["10.9.0.2/32","fd00:9::2/128"],`+
		`"peers":[{"publicKey":%q,"endpoint":"%s:%d","allowedIPs":["0.0.0.0/0"]}]}}]}`, clientPrivate, serverPublic, wgName, wgPort)
	split := fmt.Sprintf(`{"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":%[1]d,"id":%[2]q,`+
		`"encryption":"none"},"streamSettings":{"method":"xhttp","xhttpSettings":{"path":"/ctrlz","downloadSettings":`+
		`{"address":%[3]q,"port":%[1]d,"method":"xhttp","xhttpSettings":{"path":"/ctrlz"}}}}}]}`, xhttpPort, uuid, dlName)
	second := xraylab.XC(2, 2, 1, split)
	second.AcceptedUnknown = []string{"outbounds[0].streamSettings.xhttpSettings.downloadSettings"}

	l.Configure(func(o *xray.Options) {
		o.Unbound = res.Addr()
		o.Timing.ProbeEvery = 2 * time.Second // a first handshake that a slow runner drops is asked again soon
	})
	l.Probes = []string{behindExit + "probe"}
	l.Start()
	l.Config(xraylab.XC(1, 1, 1, wg), second)
	l.WaitHealthy(1)
	l.WaitHealthy(2)

	through := func(socks, path string) bool {
		_, ok := xray.SocksProber{Timeout: 4 * time.Second}.Probe(context.Background(), socks, []string{behindExit + path})
		return ok
	}
	socks := map[byte]string{1: l.Socks(1), 2: l.Socks(2)}
	for n, path := range map[byte]string{1: "through-wireguard", 2: "through-the-download-half"} {
		if !through(socks[n], path) || !target.saw("/"+path) {
			t.Fatalf("no connection passes through config %d\n%s", n, l.Diag())
		}
	}
	for _, name := range []string{wgName, dlName} {
		if len(res.Given(name)) == 0 {
			t.Errorf("the identified resolver was never asked for %s", name)
		}
	}
	if n := hostLookups(t); n != 0 {
		t.Fatalf("Xray sent %d packets to a resolver on port 53", n)
	}

	// A name behind the wireguard exit is asked through the tunnel, not of the identified resolver, and as
	// IPv4 only although the paste gave the tunnel an IPv6 address too (7.4).
	// Mutation: the IPv6 entry left in "address", which has Xray ask AAAA.
	const site = "site.behind.lab"
	if _, ok := (xray.SocksProber{Timeout: 4 * time.Second}).Probe(context.Background(), socks[1], []string{"http://" + site + "/named"}); !ok || !target.saw("/named") {
		t.Fatalf("a name behind the wireguard exit is not reached\n%s", l.Diag())
	}
	if got := names.asked(site); !slices.Contains(got, dns.TypeA) || slices.Contains(got, dns.TypeAAAA) {
		t.Errorf("types asked through the tunnel for %s: %v, want A alone", site, got)
	}
	if n := len(res.Given(site)); n != 0 {
		t.Errorf("the identified resolver was asked for %s", site)
	}

	// The control: without it, a rule that matches nothing would read the same as a node that asks nothing.
	slot := "a"
	if strings.HasPrefix(socks[1], xray.SlotAddr("b")+":") {
		slot = "b"
	}
	cfg, taken := withoutSockopts(t, l.SlotJSON(slot))
	if taken != 2 {
		t.Fatalf("the slot's file holds %d of the 2 sockopts that the control takes out", taken)
	}
	control := func(n byte) string {
		_, port, err := net.SplitHostPort(socks[n])
		if err != nil {
			t.Fatal(err)
		}
		return net.JoinHostPort(controlAddr, port)
	}
	// The installed copy: the job fetches the binary into a directory that only its own user can enter.
	startXray(t, "the control", l.Layout.Binary(xraylab.Release), cfg, &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, control(2))
	for n, path := range map[byte]string{1: "control-wireguard", 2: "control-download-half"} {
		before := hostLookups(t)
		if through(control(n), path) || target.saw("/"+path) {
			t.Fatalf("config %d passes without its sockopt, so this lab proves nothing about it", n)
		}
		if after := hostLookups(t); after == before {
			t.Fatalf("config %d without its sockopt did not try the host's resolver (%d packets before and after)", n, before)
		}
	}
}
