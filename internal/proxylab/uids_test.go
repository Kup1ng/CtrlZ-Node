//go:build linux && ctrlz_xraylab

package proxylab

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/nft"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
)

// The part uids of the lab: T-057 and the G7 cases of T-368 (p4b-proxy 15.2 and 15.4). The node is
// the same as in the other parts, with two things more that the ruleset has to judge: it has a
// free_ip, and the other node of its table stands on the exit side, so that its addresses are ones
// the node could really reach if the table let it.

const (
	uidsPart = "uids"

	// The node's own addresses beside dns_ip and proxy_ip. freeIP2 is what a change of the node's
	// base moves the advertised free address to, which makes the manager rebuild.
	freeIP  = "11.90.1.3"
	freeIP2 = "11.90.1.4"
	// unnamedIP is an address of the host that no config, table or file names.
	unnamedIP = "11.90.2.9"

	// The other node of the pair table.
	peerDNSIP   = "11.92.0.90"
	peerProxyIP = "11.92.0.91"
	peerFreeIP  = "11.92.0.92"

	v6Host   = "2a0f:9999:90::1"
	v6Router = "2a0f:9999:90::2"
	v6Far    = "2a0f:9999:92::80"

	hostPort = 2998 // the lab's listeners on the host's own addresses
	farPort  = 2997 // and on the addresses of the far side
)

// privateKinds is one address of each non-public kind that the far side can carry (p4b 15.2).
var privateKinds = map[string]string{
	"p10": "10.254.0.1", "p172": "172.31.254.1", "p192": "192.168.254.1", "p100": "100.100.254.1", "meta": "169.254.169.254",
}

// uidsSetup is setup for a part that needs no load and no tenant, with the pair table of this part.
func uidsSetup(t *testing.T) *labState {
	t.Helper()
	skipBaseline = true
	labPeer.dns, labPeer.proxy, labPeer.free = peerDNSIP, peerProxyIP, peerFreeIP
	s := setup(t)
	uidsNetwork(t, s)
	return s
}

func uidsConfig() *hubv1.NodeConfig {
	c := nodeConfig(configSet(nLocations))
	c.FreeBindIp, c.FreeAdvertisedIp = ip4(freeIP), ip4(freeIP)
	return c
}

// uidsNode starts the node with no memory of the case before, so that every case starts in slot a
// with no drain left.
func (s *labState) uidsNode(t testing.TB) {
	t.Helper()
	stopNode()
	clearXrayState(t)
	s.node(t, uidsConfig())
}

// ---- the addresses and the listeners

// target is one listener of the lab. It counts who arrives and answers the probe.
type target struct {
	addr string
	n    atomic.Int64
}

func (g *target) serve(c net.Conn) {
	g.n.Add(1)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
		_, _ = io.WriteString(c, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	}
}

var (
	targetsOnce sync.Once
	targets     map[string]*target
)

// uidsNetwork gives the host, the router and the far side the addresses of the part and opens a
// listener on each. They are made once; scripts/proxy-lab.sh takes them away with the links.
func uidsNetwork(t *testing.T, s *labState) {
	t.Helper()
	targetsOnce.Do(func() { targets = makeNetwork(t, s) })
	if targets == nil {
		t.Fatal("the addresses of the part did not come up in an earlier case")
	}
}

func makeNetwork(t *testing.T, s *labState) map[string]*target {
	t.Helper()
	ip := func(args ...string) {
		t.Helper()
		if _, err := run("ip", args...); err != nil {
			t.Fatal(err)
		}
	}
	sysctl := func(ns string, kv ...string) {
		t.Helper()
		args := append([]string{"-qw"}, kv...)
		name := "sysctl"
		if ns != "" {
			args, name = append([]string{"netns", "exec", ns, "sysctl"}, args...), "ip"
		}
		if _, err := run(name, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []string{freeIP, freeIP2, unnamedIP} {
		ip("addr", "replace", a+"/32", "dev", "ctrlz-h")
	}
	// The private addresses go through a table of their own: the runner may already route one of
	// them (169.254.169.254 on a cloud machine), and the main table is left alone.
	for _, a := range privateKinds {
		ip("-n", nsFar, "addr", "add", a+"/32", "dev", "lo")
		ip("-n", nsRouter, "route", "add", a+"/32", "via", "11.92.0.2")
		ip("route", "add", a+"/32", "via", "11.90.0.2", "dev", "ctrlz-h", "table", "90")
		ip("rule", "add", "to", a+"/32", "lookup", "90", "pref", "90")
	}
	for _, a := range []string{peerDNSIP, peerProxyIP, peerFreeIP} {
		ip("-n", nsFar, "addr", "add", a+"/24", "dev", "eth")
	}
	sysctl("", "net.ipv6.conf.ctrlz-h.disable_ipv6=0")
	sysctl(nsRouter, "net.ipv6.conf.all.disable_ipv6=0", "net.ipv6.conf.to-host.disable_ipv6=0",
		"net.ipv6.conf.to-far.disable_ipv6=0", "net.ipv6.conf.all.forwarding=1")
	sysctl(nsFar, "net.ipv6.conf.all.disable_ipv6=0", "net.ipv6.conf.eth.disable_ipv6=0")
	ip("-6", "addr", "add", v6Host+"/64", "dev", "ctrlz-h", "nodad")
	ip("-n", nsRouter, "-6", "addr", "add", v6Router+"/64", "dev", "to-host", "nodad")
	ip("-n", nsRouter, "-6", "addr", "add", "2a0f:9999:92::1/64", "dev", "to-far", "nodad")
	ip("-n", nsFar, "-6", "addr", "add", v6Far+"/64", "dev", "eth", "nodad")
	ip("-6", "route", "add", "2a0f:9999:92::/64", "via", v6Router, "dev", "ctrlz-h")
	ip("-n", nsFar, "-6", "route", "add", "default", "via", "2a0f:9999:92::1")

	out := map[string]*target{}
	far := func(key, host string) {
		g := &target{addr: net.JoinHostPort(host, strconv.Itoa(farPort))}
		go acceptAll(s.far.listen(t, g.addr), g.serve)
		out[key] = g
	}
	for key, a := range privateKinds {
		far(key, a)
	}
	far("peerdns", peerDNSIP)
	far("peerproxy", peerProxyIP)
	far("peerfree", peerFreeIP)
	far("panel", hubIP)
	far("public", siteIP)
	far("v6", v6Far)
	for key, a := range map[string]string{"dns": dnsIP, "proxy": proxyIP, "free": freeIP, "loop": "127.0.0.1", "unnamed": unnamedIP} {
		g := &target{addr: net.JoinHostPort(a, strconv.Itoa(hostPort))}
		ln, err := net.Listen("tcp", g.addr)
		if err != nil {
			t.Fatal(err)
		}
		go acceptAll(ln, g.serve)
		out[key] = g
	}
	return out
}

// inbounds are the SOCKS inbounds of the running slot: "direct" and the first config's, as the
// slot's own file names them.
func inbounds(t testing.TB, slot string) (direct, config string) {
	t.Helper()
	b, err := os.ReadFile(etcDir + "/xray/" + slot + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Inbounds []struct {
			Tag    string `json:"tag"`
			Listen string `json:"listen"`
			Port   int    `json:"port"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("the slot file does not read: %v", err)
	}
	for _, in := range doc.Inbounds {
		addr := net.JoinHostPort(in.Listen, strconv.Itoa(in.Port))
		switch {
		case in.Tag == "direct":
			direct = addr
		case strings.HasPrefix(in.Tag, "in:") && config == "":
			config = addr
		}
	}
	if !strings.HasPrefix(direct, nft.SocksAddrA+":") && !strings.HasPrefix(direct, nft.SocksAddrB+":") || config == "" {
		t.Fatalf("the slot file of %s names no direct and config inbound: %q %q", slot, direct, config)
	}
	return direct, config
}

// identifiedResolver is the one place Xray may send TCP on the host (7.4).
func identifiedResolver() string { return unbound.DefaultParams(unbound.Identified).Listen.String() }

// ---- the children

// envSpec hands a child of the test binary what to do, as JSON. Nothing in it is a secret.
const envSpec = "CTRLZ_LAB_SPEC"

// childInfo is what a child says about itself, so that no verdict rests on a child that ran as
// somebody else.
type childInfo struct {
	UID    int    `json:"uid"`
	CapEff string `json:"cap_eff"`
}

func whoAmI() childInfo {
	info := childInfo{UID: os.Getuid()}
	b, _ := os.ReadFile("/proc/self/status")
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
			info.CapEff = strings.TrimSpace(v)
		}
	}
	return info
}

// accountIDs are the uid, the gid and the groups an account has on this host, as a unit that runs
// as it would have them.
func accountIDs(t testing.TB, name string) (uid, gid uint32, groups []uint32) {
	t.Helper()
	u, err := user.Lookup(name)
	if err != nil {
		t.Fatalf("the account %s: %v", name, err)
	}
	ids, err := u.GroupIds()
	if err != nil {
		t.Fatalf("the groups of %s: %v", name, err)
	}
	num := func(s string) uint32 {
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			t.Fatalf("the account %s has no numeric id: %v", name, err)
		}
		return uint32(n)
	}
	for _, g := range ids {
		groups = append(groups, num(g))
	}
	return num(u.Uid), num(u.Gid), groups
}

// childCmd is this binary in a role as the account, with its groups and those of extra. A child of
// an account other than root holds no capability: the kernel drops them with the change of uid,
// and the child's own report is held to it.
type childCmd struct {
	account, role string
	uid           uint32
	cred          *syscall.Credential
}

func asAccount(t testing.TB, account, role string, extra ...uint32) childCmd {
	t.Helper()
	c := childCmd{account: account, role: role}
	if account != "root" {
		uid, gid, groups := accountIDs(t, account)
		c.uid, c.cred = uid, &syscall.Credential{Uid: uid, Gid: gid, Groups: append(groups, extra...)}
	}
	return c
}

// runAs runs the child and reads its answer.
func runAs[T any](t testing.TB, account, role string, spec any, extra ...uint32) T {
	t.Helper()
	out, err := childAnswer[T](asAccount(t, account, role, extra...), spec)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// childAnswer ends no test itself, so that it can run beside the test's own goroutine.
func childAnswer[T any](c childCmd, spec any) (T, error) {
	var out T
	fail := func(err error, b []byte) (T, error) {
		return out, fmt.Errorf("the %s of %s: %w: %s", c.role, c.account, err, b)
	}
	self, err := os.Executable()
	if err != nil {
		return fail(err, nil)
	}
	in, err := json.Marshal(spec)
	if err != nil {
		return fail(err, nil)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, self)
	cmd.Env, cmd.Dir, cmd.Stderr = []string{envRole + "=" + c.role, envSpec + "=" + string(in)}, "/", os.Stderr
	if c.cred != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: c.cred}
	}
	b, err := cmd.Output()
	if err != nil {
		return fail(err, b)
	}
	var who struct {
		Who childInfo `json:"who"`
	}
	if err := errors.Join(json.Unmarshal(b, &who), json.Unmarshal(b, &out)); err != nil {
		return fail(err, nil)
	}
	if who.Who.UID != int(c.uid) || c.uid != 0 && strings.Trim(who.Who.CapEff, "0") != "" {
		return fail(fmt.Errorf("it ran as uid %d with capabilities %s", who.Who.UID, who.Who.CapEff), nil)
	}
	return out, nil
}

// ---- the dials

type dialSpec struct {
	Key  string `json:"key"`
	Addr string `json:"addr"`
	// Greet asks for the SOCKS greeting after the connect: proof that an Xray inbound took it.
	Greet bool `json:"greet,omitempty"`
	// Via is a SOCKS inbound to ask for Addr through, followed by the probe.
	Via string `json:"via,omitempty"`
}

type dialResult struct {
	Key       string `json:"key"`
	Connected bool   `json:"connected"`
	Err       string `json:"err,omitempty"`
	// Reply is "socks" after a greeting, or the status line that came back through Via.
	Reply string `json:"reply,omitempty"`
}

type dialReport struct {
	Who     childInfo    `json:"who"`
	Results []dialResult `json:"results"`
}

// runDials is the child that dials as whoever it is, all targets at once.
func runDials() error {
	var specs []dialSpec
	if err := json.Unmarshal([]byte(os.Getenv(envSpec)), &specs); err != nil {
		return err
	}
	rep := dialReport{Who: whoAmI(), Results: make([]dialResult, len(specs))}
	var wg sync.WaitGroup
	for i, d := range specs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep.Results[i] = dialOne(d)
		}()
	}
	wg.Wait()
	return json.NewEncoder(os.Stdout).Encode(rep)
}

// dialErr names the two ways a filter answers: silence, which is what a drop on the way out gives,
// and a refusal of the call. Anything else is a fault of the lab's network and no verdict.
func dialErr(err error) string {
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, syscall.EPERM):
		return "eperm"
	}
	return err.Error()
}

func dialOne(d dialSpec) dialResult {
	res := dialResult{Key: d.Key}
	first := d.Addr
	if d.Via != "" {
		first = d.Via
	}
	c, err := net.DialTimeout("tcp", first, 3*time.Second)
	if err != nil {
		res.Err = dialErr(err)
		return res
	}
	defer c.Close()
	res.Connected = true
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	switch {
	case d.Via != "":
		ap, err := netip.ParseAddrPort(d.Addr)
		if err != nil {
			res.Err = err.Error()
			return res
		}
		res.Reply = socksConnect(c, ap.Addr().String(), int(ap.Port()))
	case d.Greet:
		if socksGreet(c) {
			res.Reply = "socks"
		}
	}
	return res
}

func socksGreet(c net.Conn) bool {
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return false
	}
	var hello [2]byte
	_, err := io.ReadFull(c, hello[:])
	return err == nil && hello == [2]byte{5, 0}
}

// socksConnect asks the inbound behind c for ip:port and probes what it gets. "" is a target that
// gave nothing back, whatever the inbound said of the request.
func socksConnect(c net.Conn, ip string, port int) string {
	if !socksGreet(c) {
		return ""
	}
	req := append([]byte{5, 1, 0, 1}, net.ParseIP(ip).To4()...)
	if _, err := c.Write(binary.BigEndian.AppendUint16(req, uint16(port))); err != nil {
		return ""
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0 {
		return ""
	}
	return probeOn(c)
}

// ssListening says that something listens on a TCP address of the host.
func ssListening(addr string) bool {
	out, err := run("ss", "-Hltn", "src", addr)
	return err == nil && strings.TrimSpace(out) != ""
}

// setSysctl writes a key of the host's /proc/sys for the run of one case and puts the old value
// back after it.
func setSysctl(t testing.TB, key, value string) {
	t.Helper()
	path := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(path, old, 0o644); err != nil {
			t.Error(err)
		}
	})
	got, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(got)) != value {
		t.Fatalf("%s is %q after the write of %q: %v", key, strings.TrimSpace(string(got)), value, err)
	}
}

func unitPID(unit string) int {
	n, _ := strconv.Atoi(unitProp(unit, "MainPID"))
	return n
}

// mustSystemctl is for the steps a case cannot go on without.
func mustSystemctl(t testing.TB, args ...string) {
	t.Helper()
	if _, err := systemctl(args...); err != nil {
		t.Fatal(fmt.Errorf("systemctl: %w", err))
	}
}
