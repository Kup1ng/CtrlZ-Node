//go:build unboundlab && linux

package querypath_test

// T-559: the flood campaign of the free path, against the two real Unbounds of
// the node, the real agent, dns role and query path, the agent's nftables table,
// and hostile authorities and upstreams (flood_authority_test.go).
//
// scripts/flood-lab.sh runs it inside a network namespace of its own that holds
// nothing but the loopback interface, so nothing can leave the host and the rules
// it loads touch no other traffic. Outside that it skips.
//
// Who asks, in every case:
//
//   - the identified client: an Endpoint at 127.0.0.1 on Plain DNS, cached and
//     new names, with a stub's retries;
//   - the proven free client: a stranger over TCP at FREE_IP, a new name each time;
//   - the flood, when the case has one: strangers on UDP from many networks, as a
//     spoofed source would look to the node (no server cookie). Some cases have
//     another flood, and flood_cases_lab_test.go says what each of them is.
//
// How it is judged. A shared runner can be slow by any factor, so nothing is
// judged against an absolute number of this file's making: each resolve mode is
// first measured with no flood, in the same run, and the flooded cases of that
// mode are held to it.
//
//   - the identified client is answered every time, and its p99 is at most ten
//     times the baseline's or one second over it, whichever is more;
//   - the proven free client is never REFUSED and at least 98 in 100 are answered
//     (but not judged where the flood itself is of proven sources);
//   - free misses in flight never exceed free_inflight (256);
//   - no heartbeat reports a resolve path unhealthy or the node Isolated, which is
//     what would set rd and move answers to the pair peer (SC 8a.6, row F2);
//   - no upstream of the free path is ever unhealthy. The free Unbound's own probe
//     is printed and not judged: a flood under com, net and org meets that
//     process's rate limit for those zones, which the probe's random name is in;
//   - with the free Unbound killed, free misses are SERVFAIL and the identified
//     client does not notice;
//   - spoofable sources get no more answer bytes than the response limit allows;
//   - a flood of proven sources under new, slow and hostile names (provenRandom)
//     is held to their half of free_qps and of free_inflight, and the identified
//     client keeps all its answers under it, in every resolve mode;
//   - no connection-tracking entry is made for port 53 of the node's addresses or
//     for the free Unbound's queries.
//
// What the flood itself gets (which rcodes, how many TC=1) is printed and not
// judged: it depends on the runner. One FLOOD line per case carries the figures.
// The lab does not say what rate a server withstands.

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/fakehub"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/nets"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/nft"
	agentunbound "github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/dnsrole"
	"github.com/Kup1ng/CtrlZ-Node/internal/querypath"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

const (
	floodFreeQPS = 2000
	// floodRate is the spoofed flood: twice free_qps, the unvalidated share of
	// which is half of free_qps.
	floodRate = 2 * floodFreeQPS
	// floodBase makes the names under com, net and org ones nobody has.
	floodBase = "ctrlz-floodlab-zz9q"

	identifiedIP = "127.0.0.1"
	// otherTenantIP is the Plain DNS source of a second Endpoint, of another
	// account.
	otherTenantIP = "127.0.0.2"
	provenIP      = "127.30.0.1"
	floodSources  = 64

	// farIP is the client across a wire (startFarClient), and farNS its namespace,
	// which scripts/flood-lab.sh takes away when the lab is killed.
	farIP = "11.7.0.2"
	farNS = "ctrlz-flood-far"

	baseTime = 12 * time.Second
	caseTime = 20 * time.Second
)

// ---- the host side of the lab

// requireLabNamespace refuses to load rules or to flood anywhere but in the
// lab's own network namespace.
func requireLabNamespace(t *testing.T) {
	t.Helper()
	if os.Getenv("CTRLZ_FLOOD_NETNS") != "1" {
		t.Skip("the flood lab runs through scripts/flood-lab.sh, in a network namespace of its own")
	}
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifs {
		// An interface that is down carries nothing: a new namespace can hold the
		// tunnel devices of modules the host has loaded.
		if i.Flags&net.FlagLoopback == 0 && i.Flags&net.FlagUp != 0 {
			t.Fatalf("the flood lab is set for a namespace of its own, and this one has the interface %s", i.Name)
		}
	}
}

// applyLabNft loads the node's own table, and a rule that reads the connection
// state so that the namespace tracks connections at all: without it the check for
// entries that must not exist could not fail.
func applyLabNft(t *testing.T) {
	t.Helper()
	conf, err := nft.Render(nft.Params{DNSIP: netip.MustParseAddr(identifiedIP), FreeIP: netip.MustParseAddr(freeBindAddr),
		PanelAddrs: []netip.Addr{netip.MustParseAddr("11.0.0.60")},
		FreePortLo: agentunbound.FreePortLo, FreePortHi: agentunbound.FreePortHi})
	if err != nil {
		t.Fatal(err)
	}
	conf += "\ntable inet flood_ct {\n\tchain flood_in { type filter hook input priority filter; ct state new counter; }\n" +
		"\tchain flood_out { type filter hook output priority filter; ct state new counter; }\n" +
		// The connection flood comes from the node's own host, so its packets pass the
		// output hook, which the node's table leaves alone. A real client's to port 53
		// are never tracked; left tracked, this flood would fill the namespace's table
		// and drop the identified client's packets for a reason no node has.
		"\tchain flood_raw { type filter hook output priority raw; ip saddr 127.12.0.0/16 notrack; ip daddr 127.12.0.0/16 notrack; }\n}\n"
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(conf)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v: %s", err, out)
	}
}

// startFarClient makes a second namespace joined to the lab's by one wire. The lab's
// other clients run on the node's own host, so their queries pass the output hook, which
// the node's table leaves alone, and come in over the loopback interface as packets the
// kernel has seen. Only a client across a wire comes in as every real one does, through
// prerouting alone, where the notrack rules for port 53 stand. The node's addresses are
// loopback ones, hence route_localnet on both ends; the far loopback interface stays
// down, so there they are addresses like any other.
func startFarClient(t *testing.T) {
	t.Helper()
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
	}
	run("ip", "netns", "add", farNS)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", farNS).Run() })
	run("ip", "link", "add", "fl-node", "type", "veth", "peer", "name", "fl-far", "netns", farNS)
	run("ip", "addr", "add", "11.7.0.1/30", "dev", "fl-node")
	run("sysctl", "-qw", "net.ipv4.conf.fl-node.route_localnet=1")
	run("ip", "link", "set", "fl-node", "up")
	run("ip", "-n", farNS, "addr", "add", farIP+"/30", "dev", "fl-far")
	run("ip", "netns", "exec", farNS, "sysctl", "-qw", "net.ipv4.conf.fl-far.route_localnet=1")
	run("ip", "-n", farNS, "link", "set", "fl-far", "up")
	for _, at := range []string{identifiedIP, freeBindAddr} {
		run("ip", "-n", farNS, "route", "add", at+"/32", "dev", "fl-far")
	}
}

// TestFloodFarClient is no test of its own: it is what checkConntrack runs in the far
// namespace. A stranger on DNS_IP may get no answer over UDP, so only TCP must answer,
// which shows that the wire carries. The connection to port 853 is the control: nothing
// takes that port out of the connection tracking.
func TestFloodFarClient(t *testing.T) {
	switch os.Getenv("CTRLZ_FLOOD_FAR") {
	case "1":
	case "spray":
		farSpray(t)
		return
	default:
		t.Skip("the flood lab's client in its other namespace")
	}
	for _, at := range []string{identifiedIP, freeBindAddr} {
		udp := &dns.Client{Timeout: 200 * time.Millisecond}
		for range 20 {
			_, _, _ = udp.Exchange(q("ok-far.ctrlzlab", dns.TypeA), net.JoinHostPort(at, "53"))
		}
		tcp := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}
		for range 5 {
			if _, _, err := tcp.Exchange(q("ok-far.ctrlzlab", dns.TypeA), net.JoinHostPort(at, "53")); err != nil {
				t.Fatalf("no answer from %s over TCP: %v", at, err)
			}
		}
	}
	cn, err := net.DialTimeout("tcp", net.JoinHostPort(identifiedIP, "853"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = cn.Close()
}

// checkConntrack has the far client ask and reads the table right after. recursive says
// that the identified Unbound was asking authorities just before.
func checkConntrack(t *testing.T, recursive bool) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	far := exec.Command("ip", "netns", "exec", farNS, self, "-test.run", "^TestFloodFarClient$", "-test.v")
	far.Env = append(os.Environ(), "CTRLZ_FLOOD_FAR=1")
	if out, err := far.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestFloodFarClient") {
		t.Fatalf("the client across the wire: %v: %s", err, out)
	}
	out, err := exec.Command("conntrack", "-L").Output()
	if err != nil {
		t.Fatalf("conntrack -L: %v", err)
	}
	tracked, toAuthority, control := 0, 0, 0
	for _, line := range strings.Split(string(out), "\n") {
		// The first src, dst, sport and dport of a line are the original direction.
		kv := map[string]string{}
		for _, f := range strings.Fields(line) {
			if k, v, ok := strings.Cut(f, "="); ok {
				if _, seen := kv[k]; !seen {
					kv[k] = v
				}
			}
		}
		if kv["src"] == farIP && kv["dport"] == "853" {
			control++
		}
		if kv["dport"] != "53" {
			continue
		}
		sport, _ := strconv.Atoi(kv["sport"])
		switch {
		case kv["dst"] == identifiedIP || kv["dst"] == freeBindAddr:
			if kv["src"] != farIP {
				continue // tracked on its way out of a client on the node's own host (startFarClient)
			}
			t.Errorf("a connection-tracking entry for port 53 of a node address: %s", line)
			tracked++
		case strings.HasPrefix(line, "udp") && sport >= agentunbound.FreePortLo && sport <= agentunbound.FreePortHi:
			t.Errorf("a connection-tracking entry for a query of the free Unbound: %s", line)
			tracked++
		case strings.HasPrefix(kv["dst"], "11.0.0."):
			toAuthority++
		}
		if tracked > 3 {
			break
		}
	}
	// The far client's connection to port 853 and the identified Unbound's queries are
	// tracked as usual, which shows that the table above records what comes in and what
	// goes out.
	if control == 0 {
		t.Error("no entry for the far client's connection to port 853: what comes in is not tracked and the check proves nothing")
	}
	if recursive && toAuthority == 0 {
		t.Error("no entry for the identified Unbound's queries: the lab's connection tracking is off and the check proves nothing")
	}
	t.Logf("FLOOD case=conntrack node_and_free_entries=%d identified_unbound_entries=%d far_853_entries=%d", tracked, toAuthority, control)
}

// ---- the real Unbounds

type labProc struct {
	p    agentunbound.Params
	conf string
	cmd  *exec.Cmd
	done chan struct{}
}

func (p *labProc) kill() {
	_ = p.cmd.Process.Kill()
	<-p.done
}

type tailBuf struct {
	mu sync.Mutex
	b  []byte
}

func (s *tailBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b = append(s.b, p...)
	if len(s.b) > 16000 {
		s.b = append([]byte(nil), s.b[len(s.b)-16000:]...)
	}
	return len(p), nil
}

func (s *tailBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return string(s.b)
}

// startLabUnbound renders the node's own configuration of a kind and runs it. Only
// what the lab cannot share with a node changes: the directories, the user, the
// root files, IPv4 alone, and errors on stderr instead of /dev/null.
func startLabUnbound(t *testing.T, bin, dir, name string, kind agentunbound.Kind) *labProc {
	t.Helper()
	p := agentunbound.DefaultParams(kind)
	p.Dir, p.RunDir = filepath.Join(dir, name, "lib"), filepath.Join(dir, name, "run")
	for _, d := range []string{p.Dir, p.RunDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	p.User, p.IPv6 = "root", false
	// What the agent gives both processes from the PairTable (SC 5.2a): no
	// delegation may send them to a node.
	var nodes [][]netip.Prefix
	for _, ne := range storetest.Table(3, 0).Nodes {
		a, _ := netip.AddrFromSlice(ne.DnsIp)
		nodes = append(nodes, nets.ForAddr(a))
	}
	p.DoNotQuery = nets.Merge(nodes...)
	p.TrustAnchor, p.RootHints = filepath.Join(dir, "anchor.key"), filepath.Join(dir, "root.hints")
	conf, err := agentunbound.Render(p)
	if err != nil {
		t.Fatal(err)
	}
	const silent = `logfile: "/dev/null"`
	if !strings.Contains(conf, silent) {
		t.Fatalf("the rendered configuration has no %s", silent)
	}
	conf = strings.Replace(conf, silent, `logfile: ""`, 1)
	path := filepath.Join(dir, name+".conf")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	proc := &labProc{p: p, conf: path, cmd: exec.Command(bin, "-d", "-c", path), done: make(chan struct{})}
	out := &tailBuf{}
	proc.cmd.Stdout, proc.cmd.Stderr = out, out
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("unbound %s, the end of its output:\n%s", name, out.String())
		}
	})
	if err := proc.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = proc.cmd.Wait(); close(proc.done) }()
	t.Cleanup(proc.kill)
	c := &dns.Client{Timeout: 2 * time.Second}
	eventually(t, 40*time.Second, "unbound "+name, func() bool {
		r, _, err := c.Exchange(q("ok-start.ctrlzlab", dns.TypeA), p.Listen.String())
		return err == nil && hasA(r, labAnswerIP)
	})
	return proc
}

// prepareUnbound writes the root files and copies the binary out of the path the
// distribution's AppArmor profile is attached to.
func prepareUnbound(t *testing.T, dir string, sec *labSigner) string {
	t.Helper()
	// An anchor of a name nobody asks, so that the file is a real one, and the
	// anchor of the one signed zone.
	other := &dns.DNSKEY{Hdr: dns.RR_Header{Name: "invalid.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
	if _, err := other.Generate(256); err != nil {
		t.Fatal(err)
	}
	src, err := exec.LookPath("unbound")
	if err != nil {
		src = "/usr/sbin/unbound"
	}
	bin, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("no unbound binary: %v", err)
	}
	for name, body := range map[string]string{
		"anchor.key": other.String() + "\n" + sec.ksk.String() + "\n",
		"root.hints": ". 3600000 IN NS a.ctrlzroot.\na.ctrlzroot. 3600000 IN A " + labRootIP + "\n",
		"unbound":    string(bin),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "unbound")
}

// controls shows that the hostile zones are what the cases say they are.
func controls(t *testing.T, at string) {
	t.Helper()
	c := &dns.Client{Timeout: 10 * time.Second}
	m := q("ok-control.sec.ctrlzbad", dns.TypeA)
	m.SetEdns0(1232, true)
	r, _, err := c.Exchange(m, at)
	if err != nil || r.Rcode != dns.RcodeSuccess || !r.AuthenticatedData {
		t.Fatalf("the signed zone does not validate, so the DNSSEC case would not be heavy: %v %v", r, err)
	}
	r, _, err = c.Exchange(q(fmt.Sprintf("c%d-control.chain.ctrlzbad", labChainEnd-2), dns.TypeA), at)
	if err != nil || !hasA(r, labAnswerIP) {
		t.Fatalf("the CNAME chain does not resolve: %v %v", r, err)
	}
}

// ---- the node

type floodLab struct {
	t    *testing.T
	n    *node
	s    *fakehub.Session
	ver  uint64
	free *labProc
	id   *labProc
	seq  atomic.Uint64

	// Where the free clients ask and where the proven one asks from: FREE_IP is
	// IPv4 but in the cases of one /56.
	freeAddr, provenSrc string
	// The zone of the identified client's names, and how often it asks over TCP:
	// one query in tcpEvery.
	idZone   string
	tcpEvery int
	// What the last flooded case measured.
	last caseResult
}

func startFloodLab(t *testing.T, idU, freeU *labProc) *floodLab {
	t.Helper()
	n := newNode(t)
	d1, h1 := profile(t, blockedName)
	ep1, cl1 := endpoint(1, h1)
	ep2, cl2 := endpoint(2, h1)
	n.addEntry([][]byte{d1}, &policyv1.ConfigEntry{
		PutEndpoints: []*policyv1.EndpointRecord{ep1, ep2}, PutClaims: []*policyv1.ClaimRecord{cl1, cl2}, PairTable: storetest.Table(3, 0),
		FreeDns: &policyv1.FreeDns{Enabled: true, Qps: floodFreeQPS, Version: 5},
	})
	n.startAgent()
	s, err := n.hub.NextSession(15 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Send(serverTime())
	cfg := freeNodeConfig(1, commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE)
	_ = s.Send(nodeConfigMsg(cfg))
	_ = s.Send(headNotice(1))
	if _, err := s.Wait(60*time.Second, func(m *hubv1.NodeMessage) bool { return m.GetApplyResult().GetSeq() == 1 && m.GetApplyResult().Ok }); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "the NodeConfig", func() bool { return lastNodeVersion(s) == 1 })
	_ = s.Send(clearRoleMsg(cfg))
	_ = s.Send(n.certBundleMsg())
	eventually(t, 30*time.Second, "the zone key", func() bool { return n.keyFiles() >= 1 })

	ports := listen.Ports{DNS: 53, TLS: 853, HTTPS: 443}
	n.startDNSWith(idU.p.Listen.String(), func(dc *dnsrole.Config) {
		dc.Ports = ports
		dc.Build = querypath.Factory(querypath.Options{
			LocalUnbound: idU.p.Listen, IntervalUnit: time.Second,
			Free:    querypath.FreeOptions{Unbound: freeU.p.Listen},
			OnBuilt: func(j *querypath.Join) { n.join = j },
		})
	})
	n.ports = ports
	l := &floodLab{t: t, n: n, s: s, ver: 1, free: freeU, id: idU, freeAddr: freeBindAddr, provenSrc: provenIP, idZone: "ctrlzlab", tcpEvery: 10}
	l.ready()
	// A path not yet measured is left out of the Heartbeat, so "no Heartbeat says a
	// path is down" would hold for a node that never measured one. A freshly started
	// node with the real Unbound has to say that its path is healthy.
	local := wire.LocalUnboundID()
	eventually(t, 60*time.Second, "the real Unbound reported healthy", func() bool {
		for _, u := range lastHeartbeat(s).Upstreams {
			if string(u.Id) == string(local[:]) {
				return u.Healthy
			}
		}
		return false
	})
	return l
}

// ready waits until both clients are answered.
func (l *floodLab) ready() {
	l.t.Helper()
	var id bool
	var free int
	defer func() {
		if id && free == dns.RcodeSuccess {
			return
		}
		// Which of the two is silent, and what each says to one plain question.
		l.t.Logf("identified answered=%v, free rcode=%d (-1 is no reply), free health=%+v, free misses=%d", id, free, l.n.join.LabFreeHealth(), l.n.join.LabFreeMisses())
		for _, at := range []string{identifiedIP, l.freeAddr} {
			for _, network := range []string{"udp", "tcp"} {
				c := &dns.Client{Net: network, Timeout: 3 * time.Second}
				r, _, err := c.Exchange(q("ok-why.ctrlzlab", dns.TypeA), net.JoinHostPort(at, "53"))
				l.t.Logf("%s over %s: %v %v", at, network, err, r)
			}
		}
	}()
	eventually(l.t, 90*time.Second, "an identified and a free answer", func() bool {
		n := l.seq.Add(1)
		// UDP alone gets TC=1 until a query from a proven source has refreshed the claim (p4-nodes.md 7.6), which a real client does
		// with its retry over TCP. One such query lasts an hour, longer than this lab; from here on UDP must answer by itself.
		id = l.askIdentified(fmt.Sprintf("id-t%d.ctrlzlab", n), true) && l.askIdentified(fmt.Sprintf("id-r%d.ctrlzlab", n), false)
		free = l.askProven(fmt.Sprintf("p-r%d.ctrlzlab", n))
		return id && free == dns.RcodeSuccess
	})
}

// apply sends the next NodeConfig and waits until it is in force.
func (l *floodLab) apply(cfg *hubv1.NodeConfig) {
	l.t.Helper()
	_ = l.s.Send(nodeConfigMsg(cfg))
	eventually(l.t, 30*time.Second, "the NodeConfig", func() bool { return lastNodeVersion(l.s) == cfg.Version })
	l.ready()
}

func (l *floodLab) config(mode commonv1.ResolveMode, ups ...*hubv1.Upstream) *hubv1.NodeConfig {
	l.ver++
	return freeNodeConfig(l.ver, mode, ups...)
}

func labUpstreamRow(id byte, kind commonv1.UpstreamKind, port int) *hubv1.Upstream {
	return &hubv1.Upstream{Id: []byte(strings.Repeat(string(rune(id)), 16)), Kind: kind, Address: net.JoinHostPort(labUpHost, strconv.Itoa(port)),
		BootstrapIp: net.ParseIP(labUpIP).To4(), TimeoutMs: 5000, HealthIntervalS: 5}
}

// ---- the clients

// askIdentified asks like a stub: three tries of 1.5 s on UDP, or one on TCP.
func (l *floodLab) askIdentified(name string, tcp bool) bool {
	m := q(name, dns.TypeA)
	if tcp {
		c := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}
		r, _, err := c.Exchange(m, net.JoinHostPort(identifiedIP, "53"))
		return err == nil && hasA(r, labAnswerIP)
	}
	c := &dns.Client{Timeout: 1500 * time.Millisecond}
	for range 3 {
		r, _, err := c.Exchange(m, net.JoinHostPort(identifiedIP, "53"))
		if err == nil {
			return hasA(r, labAnswerIP)
		}
	}
	return false
}

// askProven is one free query over TCP; -1 is no reply.
func (l *floodLab) askProven(name string) int {
	d := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(l.provenSrc)}}
	cn, err := d.Dial("tcp", net.JoinHostPort(l.freeAddr, "53"))
	if err != nil {
		return -1
	}
	defer cn.Close()
	r, err := framedAsk(cn, q(name, dns.TypeA))
	if err != nil {
		return -1
	}
	if r.Rcode == dns.RcodeSuccess && !hasA(r, labAnswerIP) {
		return -1
	}
	return r.Rcode
}

// ---- the flood

type floodStats struct {
	sent, tc, bytes atomic.Int64
	rcodes          [16]atomic.Int64
	// total also counts what a flood of one source among several counts.
	total *floodStats
}

func (f *floodStats) add() {
	f.sent.Add(1)
	if f.total != nil {
		f.total.add()
	}
}

// passed counts the answers that got past the shares: not truncated, not REFUSED.
func (f *floodStats) passed() (n int64) {
	for i := range f.rcodes {
		if i != dns.RcodeRefused {
			n += f.rcodes[i].Load()
		}
	}
	return n
}

func (f *floodStats) reply(b []byte) {
	if len(b) < 12 {
		return
	}
	if f.total != nil {
		f.total.reply(b)
	}
	if b[2]&0x02 != 0 {
		f.tc.Add(1)
		return
	}
	f.bytes.Add(int64(len(b)))
	f.rcodes[b[3]&0x0f].Add(1)
}

func (f *floodStats) codes() string {
	var out []string
	for i := range f.rcodes {
		if n := f.rcodes[i].Load(); n > 0 {
			out = append(out, fmt.Sprintf("%s:%d", dns.RcodeToString[i], n))
		}
	}
	return strings.Join(out, ",")
}

// udpFlood sends qps queries a second to port 53 of dst, spread over the sources,
// until ctx ends. next makes each query.
func udpFlood(ctx context.Context, t *testing.T, wg *sync.WaitGroup, srcs []net.IP, dst string, qps int, next func(i int) *dns.Msg, st *floodStats) {
	t.Helper()
	var conns []*net.UDPConn
	for _, src := range srcs {
		c, err := net.DialUDP("udp", &net.UDPAddr{IP: src}, &net.UDPAddr{IP: net.ParseIP(dst), Port: 53})
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadBuffer(1 << 20)
		conns = append(conns, c)
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := make([]byte, 4096)
			for {
				n, err := c.Read(b)
				if err != nil {
					return
				}
				st.reply(b[:n])
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() {
			// The replies of the last queries are counted before the sockets go.
			time.Sleep(time.Second)
			for _, c := range conns {
				_ = c.Close()
			}
		}()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		start, i := time.Now(), 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			// What the rate owes by now, so a late tick does not lower the flood.
			for due := int(time.Since(start).Seconds() * float64(qps)); i < due && ctx.Err() == nil; i++ {
				if w, err := next(i).Pack(); err == nil {
					_, _ = conns[i%len(conns)].Write(w)
					st.add()
				}
			}
		}
	}()
}

// tcpFlood pipelines qps queries a second on one TCP connection from src to port
// 53 of dst.
func tcpFlood(ctx context.Context, t *testing.T, wg *sync.WaitGroup, src, dst string, qps int, next func(i int) *dns.Msg, st *floodStats) {
	t.Helper()
	d := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
	cn, err := d.Dial("tcp", net.JoinHostPort(dst, "53"))
	if err != nil {
		t.Fatal(err)
	}
	streamFlood(ctx, wg, cn, qps, next, st)
}

// streamFlood pipelines qps queries a second on a connection that takes framed
// queries, and closes it when ctx ends.
func streamFlood(ctx context.Context, wg *sync.WaitGroup, cn net.Conn, qps int, next func(i int) *dns.Msg, st *floodStats) {
	wg.Add(2)
	go func() {
		defer wg.Done()
		var l [2]byte
		b := make([]byte, 65535)
		for {
			if _, err := io.ReadFull(cn, l[:]); err != nil {
				return
			}
			n := int(l[0])<<8 | int(l[1])
			if _, err := io.ReadFull(cn, b[:n]); err != nil {
				return
			}
			st.reply(b[:n])
		}
	}()
	go func() {
		defer wg.Done()
		defer cn.Close()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		start, i := time.Now(), 0
		for {
			select {
			case <-ctx.Done():
				time.Sleep(time.Second)
				return
			case <-tick.C:
			}
			for due := int(time.Since(start).Seconds() * float64(qps)); i < due && ctx.Err() == nil; i++ {
				w := frameMsg(next(i))
				_ = cn.SetWriteDeadline(time.Now().Add(time.Second))
				if _, err := cn.Write(w); err != nil {
					return // the node reads it no faster; what was sent counts
				}
				st.add()
			}
		}
	}()
}

// spoofed are the sources of the flood, each in a /24 of its own.
func spoofed() []net.IP {
	var out []net.IP
	for i := range floodSources {
		out = append(out, net.IPv4(127, 10, byte(i), 1))
	}
	return out
}

func randomLabel() string {
	var b [8]byte
	for i := range b {
		b[i] = byte(rand.Uint32())
	}
	return hex.EncodeToString(b[:])
}

// randomName is the random-name flood under com, net and org, under the real
// metric.gstatic.com and in the form of a stub's DoT probe there. Those two are
// wildcard rows (SC 8), so a stranger's reach the free path like any other name, and
// the lab's own authority answers them.
func randomName(i int) *dns.Msg {
	r := "rnd-" + randomLabel()
	switch i % 5 {
	case 0:
		return q(r+"."+floodBase+".com", dns.TypeA)
	case 1:
		return q(r+"."+floodBase+".net", dns.TypeA)
	case 2:
		return q(r+".org", dns.TypeA)
	case 3:
		return q(r+"."+labMetricZone, dns.TypeA)
	}
	return q(r+"-dnsotls-ds."+labMetricZone, dns.TypeA)
}

// metricReached checks that the flood's names under metric.gstatic.com, both forms,
// were looked up by the free Unbound: a free path that refused the row would pass
// the case without it.
func (l *floodLab) metricReached(name string, seen *labSeen) {
	t := l.t
	t.Helper()
	plain, probe := 0, 0
	for k, n := range seen.questions() {
		switch {
		case !k.free || !strings.HasPrefix(k.name, "rnd-") || !strings.HasSuffix(k.name, "."+labMetricZone+"."):
		case strings.HasSuffix(k.name, "-dnsotls-ds."+labMetricZone+"."):
			probe += n
		default:
			plain += n
		}
	}
	t.Logf("FLOOD case=%s metric_queries=%d dnsotls_ds_queries=%d", name, plain, probe)
	if plain == 0 || probe == 0 {
		t.Errorf("case %s: the authority was asked %d random names under %s and %d of the probe's form, want some of each", name, plain, labMetricZone, probe)
	}
}

// hostileName is in turn the fan-out, the long chain and the signed zone.
func hostileName(i int) *dns.Msg {
	r := randomLabel()
	switch i % 3 {
	case 0:
		return q(r+".fan.ctrlzbad", dns.TypeA)
	case 1:
		return q("c0-"+r+".chain.ctrlzbad", dns.TypeA)
	}
	return q("ok-"+r+".sec.ctrlzbad", dns.TypeA)
}

// slowName holds a free miss for labSlow at an upstream.
func slowName(int) *dns.Msg { return q("slow-"+randomLabel()+".ctrlzlab", dns.TypeA) }

// ---- one case

type caseResult struct {
	idSent, idOK             int
	idP99                    time.Duration
	prSent, prOK             int
	prRefused, prServfail    int
	missesMax                int
	unhealthy, freeUnhealthy []string
	// freeLocalDown says that the free Unbound failed a probe.
	freeLocalDown bool
}

// measure runs the two clients for d, with whatever flood is running.
func (l *floodLab) measure(d time.Duration, comToo bool) caseResult {
	var res caseResult
	var mu sync.Mutex
	var lat []time.Duration
	var wg sync.WaitGroup
	from := len(l.s.Messages())
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()

	every := func(gap time.Duration, f func(i int)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tick := time.NewTicker(gap)
			defer tick.Stop()
			for i := 0; ; i++ {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
				wg.Add(1)
				go func() { defer wg.Done(); f(i) }()
			}
		}()
	}
	every(40*time.Millisecond, func(i int) {
		// Half the names are twenty that the cache holds, half are new.
		name := fmt.Sprintf("id-c%d.%s", i%20, l.idZone)
		if i%2 == 1 {
			name = fmt.Sprintf("id-n%d.%s", l.seq.Add(1), l.idZone)
		}
		start := time.Now()
		ok := l.askIdentified(name, i%l.tcpEvery == 0)
		took := time.Since(start)
		mu.Lock()
		defer mu.Unlock()
		res.idSent++
		if ok {
			res.idOK++
		}
		lat = append(lat, took)
	})
	every(70*time.Millisecond, func(i int) {
		name := fmt.Sprintf("p-%d.ctrlzlab", l.seq.Add(1))
		if comToo && i%2 == 1 {
			name = fmt.Sprintf("p-%d.%s.com", l.seq.Add(1), floodBase)
		}
		rc := l.askProven(name)
		mu.Lock()
		defer mu.Unlock()
		res.prSent++
		switch rc {
		case dns.RcodeSuccess:
			res.prOK++
		case dns.RcodeRefused:
			res.prRefused++
		case dns.RcodeServerFailure:
			res.prServfail++
		}
	})
	seen := map[string]bool{}
	every(20*time.Millisecond, func(i int) {
		n := l.n.join.LabFreeMisses()
		var down []string
		local := false
		if i%10 == 0 {
			for _, h := range l.n.join.LabFreeHealth() {
				switch {
				case h.Healthy || h.Unknown:
				case h.ID == wire.LocalUnboundID():
					local = true
				default:
					down = append(down, hex.EncodeToString(h.ID[:2]))
				}
			}
		}
		mu.Lock()
		defer mu.Unlock()
		res.missesMax = max(res.missesMax, n)
		res.freeLocalDown = res.freeLocalDown || local
		for _, id := range down {
			if !seen[id] {
				seen[id] = true
				res.freeUnhealthy = append(res.freeUnhealthy, id)
			}
		}
	})
	wg.Wait()

	for _, m := range l.s.Messages()[from:] {
		hb := m.GetHeartbeat()
		if hb == nil {
			continue
		}
		if hb.Isolated {
			res.unhealthy = append(res.unhealthy, "isolated")
		}
		for _, u := range hb.Upstreams {
			if !u.Healthy {
				res.unhealthy = append(res.unhealthy, hex.EncodeToString(u.Id[:2]))
			}
		}
	}
	slices.Sort(res.unhealthy)
	res.unhealthy = slices.Compact(res.unhealthy)
	if len(lat) > 0 {
		slices.Sort(lat)
		res.idP99 = lat[min(len(lat)*99/100, len(lat)-1)]
	}
	return res
}

func p99Limit(base time.Duration) time.Duration { return max(10*base, base+time.Second) }

// provenWant is what a case expects of the proven free client.
type provenWant int

const (
	provenAnswered provenWant = iota
	// provenServfail is the case with no free Unbound.
	provenServfail
	// provenNotJudged is a flood of proven sources, which takes the share the
	// proven client is one of.
	provenNotJudged
)

// judge prints the case's line and fails on what the campaign does not allow.
func judge(t *testing.T, name string, r, base caseResult, f *floodStats, want provenWant) {
	t.Helper()
	line := fmt.Sprintf("FLOOD case=%s identified=%d/%d p99=%s p99_limit=%s proven=%d/%d refused=%d servfail=%d misses_max=%d unhealthy=%v free_unhealthy=%v free_unbound_probe_failed=%v",
		name, r.idOK, r.idSent, r.idP99.Round(time.Millisecond), p99Limit(base.idP99).Round(time.Millisecond),
		r.prOK, r.prSent, r.prRefused, r.prServfail, r.missesMax, r.unhealthy, r.freeUnhealthy, r.freeLocalDown)
	if f != nil {
		line += fmt.Sprintf(" flood_sent=%d flood_tc=%d flood_bytes=%d flood_rcodes=%s", f.sent.Load(), f.tc.Load(), f.bytes.Load(), f.codes())
	}
	t.Log(line)
	bad := func(format string, args ...any) { t.Errorf("case %s: "+format, append([]any{name}, args...)...) }
	if r.idSent == 0 || r.idOK != r.idSent {
		bad("%d of %d identified queries answered", r.idOK, r.idSent)
	}
	if r.idP99 > p99Limit(base.idP99) {
		bad("identified p99 %v, the unflooded %v allows %v", r.idP99, base.idP99, p99Limit(base.idP99))
	}
	switch want {
	case provenServfail:
		if r.prSent == 0 || r.prServfail != r.prSent {
			bad("free misses with no free Unbound: %d of %d SERVFAIL", r.prServfail, r.prSent)
		}
	case provenAnswered:
		if r.prSent == 0 || r.prRefused != 0 || r.prOK*100 < r.prSent*98 {
			bad("the proven free client: %d of %d answered, %d REFUSED", r.prOK, r.prSent, r.prRefused)
		}
	}
	if len(r.freeUnhealthy) != 0 {
		bad("free upstreams %v were unhealthy", r.freeUnhealthy)
	}
	if r.missesMax > 256 {
		bad("%d free misses in flight", r.missesMax)
	}
	if len(r.unhealthy) != 0 {
		bad("a heartbeat reported %v", r.unhealthy)
	}
}

// flooded measures a case with the floods that start makes, and judges it.
func (l *floodLab) flooded(name string, base caseResult, comToo bool, start func(ctx context.Context, wg *sync.WaitGroup, st *floodStats)) *floodStats {
	l.t.Helper()
	return l.under(name, base, comToo, provenAnswered, int64(caseTime.Seconds())*floodFreeQPS/2, start)
}

// under is flooded with its own expectation of the proven client, and with the
// number of queries the flood must have sent for the case to mean anything.
func (l *floodLab) under(name string, base caseResult, comToo bool, want provenWant, least int64, start func(ctx context.Context, wg *sync.WaitGroup, st *floodStats)) *floodStats {
	l.t.Helper()
	st := &floodStats{}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	start(ctx, &wg, st)
	// The flood is at full rate before anything is measured.
	time.Sleep(time.Second)
	r := l.measure(caseTime, comToo)
	cancel()
	wg.Wait()
	l.last = r
	judge(l.t, name, r, base, st, want)
	if st.sent.Load() < least {
		l.t.Errorf("case %s: the flood sent only %d queries", name, st.sent.Load())
	}
	// The next case starts with nothing of this one in flight.
	eventually(l.t, 30*time.Second, "the flood's misses to end", func() bool { return l.n.join.LabFreeMisses() == 0 })
	return st
}

func (l *floodLab) baseline(name string, comToo bool) caseResult {
	l.t.Helper()
	failed := l.t.Failed()
	r := l.measure(baseTime, comToo)
	judge(l.t, name, r, r, nil, provenAnswered)
	if !failed && l.t.Failed() {
		l.t.FailNow() // a baseline that fails leaves nothing to compare with
	}
	return r
}

// ---- the campaign

func TestFloodLab(t *testing.T) {
	requireLabNamespace(t)
	cert, caFile := labCert(t)
	// Before anything loads the system's roots: the upstreams are trusted by them.
	t.Setenv("SSL_CERT_FILE", caFile)
	sec := newLabSigner(t)
	seen := startLabAuthorities(t, sec)
	glue := startLabGlue(t)
	startLabUpstreams(t, cert)
	applyLabNft(t)
	startFarClient(t)
	dir := t.TempDir()
	bin := prepareUnbound(t, dir, sec)
	idU := startLabUnbound(t, bin, dir, "identified", agentunbound.Identified)
	freeU := startLabUnbound(t, bin, dir, "free", agentunbound.Free)
	controls(t, idU.p.Listen.String())
	l := startFloodLab(t, idU, freeU)

	udp := func(srcs []net.IP, qps int, next func(int) *dns.Msg) func(context.Context, *sync.WaitGroup, *floodStats) {
		return func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
			udpFlood(ctx, t, wg, srcs, freeBindAddr, qps, next, st)
		}
	}

	// Recursive mode.
	base := l.baseline("recursive-baseline", false)
	l.flooded("recursive-spoofed-random", base, false, udp(spoofed(), floodRate, randomName))
	l.metricReached("recursive-spoofed-random", seen)
	l.flooded("recursive-spoofed-hostile", base, false, l.counted("recursive-spoofed-hostile", seen, true, udp(spoofed(), floodRate, hostileName)))
	l.oneSource(base)
	l.responseBytes(base)
	// Eight prefixes and not five: five at a tenth each are the half already, so only more of them show the bound of the half.
	l.manyProven(base, "recursive-many-proven", 8, 4, 150, func(n, h int) string { return fmt.Sprintf("127.60.%d.%d", n, 1+h) }, "127.31.0.1")
	l.provenRandom("recursive-proven-random", base, false, seen, []int{famCom, famOrg, famMetric, famProbe, famHostile, famSlow}, 0,
		func(flood floodStart) floodStart { return l.counted("recursive-proven-random", seen, true, flood) })
	l.sweep(base, seen)
	l.apexDoT(base, seen)
	checkConntrack(t, true)

	// Upstream mode, a zone that answers slowly, for each kind that shares streams.
	for _, up := range []struct {
		name string
		kind commonv1.UpstreamKind
		port int
		pool labPoolLimit
	}{
		{"doh", commonv1.UpstreamKind_UPSTREAM_KIND_DOH, labDoHPort, dohPool},
		{"dot", commonv1.UpstreamKind_UPSTREAM_KIND_DOT, labDoTPort, dotPool},
		{"doq", commonv1.UpstreamKind_UPSTREAM_KIND_DOQ, labDoQPort, doqPool},
	} {
		l.apply(l.config(commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM, labUpstreamRow(up.name[2], up.kind, up.port)))
		b := l.baseline("upstream-"+up.name+"-baseline", false)
		slow := "upstream-" + up.name + "-spoofed-slow"
		l.flooded(slow, b, false, l.counted(slow, seen, false, udp(spoofed(), floodRate, freeSlowFan), up.pool))
		// Proven sources, whose share of the pool is all of it but the stream kept for
		// the health check. What the identified client keeps here is a result of this
		// lab's upstream, which limits no client, and no promise (p4-nodes 11.6).
		proven := "upstream-" + up.name + "-proven-random"
		l.provenRandom(proven, b, false, seen, nil, 64,
			func(flood floodStart) floodStart { return l.counted(proven, seen, false, flood, up.pool) })
		if up.name != "doq" {
			// The clients that share a fixed pool of streams among the tenants.
			l.otherTenantSlow("upstream-"+up.name+"-other-tenant-slow", b)
			checkSockets(t, "upstream-"+up.name)
		}
		checkConntrack(t, false)
	}

	// Hybrid mode: com goes to the upstreams, the rest to the local Unbounds.
	doh := labUpstreamRow('h', commonv1.UpstreamKind_UPSTREAM_KIND_DOH, labDoHPort)
	dot := labUpstreamRow('t', commonv1.UpstreamKind_UPSTREAM_KIND_DOT, labDoTPort)
	cfg := l.config(commonv1.ResolveMode_RESOLVE_MODE_HYBRID, doh, dot)
	cfg.Groups = []*hubv1.UpstreamGroup{{Name: "enc", UpstreamIds: [][]byte{doh.Id, dot.Id}}}
	cfg.Rules = []*hubv1.ResolverRule{{Order: 1, MatchType: "tld", MatchValue: "com", Group: "enc"}}
	l.apply(cfg)
	b := l.baseline("hybrid-baseline", true)
	l.flooded("hybrid-spoofed-mixed", b, true, l.counted("hybrid-spoofed-mixed", seen, true, udp(spoofed(), floodRate, func(i int) *dns.Msg {
		switch i % 3 {
		case 0:
			return q("slow-f-"+randomLabel()+"."+floodBase+".com", dns.TypeA)
		case 1:
			return randomName(i / 3)
		}
		return hostileName(i / 3)
	}), dohPool, dotPool))
	l.provenRandom("hybrid-proven-random", b, true, seen, []int{famOrg, famHostile, famSlow}, 64,
		func(flood floodStart) floodStart {
			return l.counted("hybrid-proven-random", seen, true, flood, dohPool, dotPool)
		})
	checkSockets(t, "hybrid")
	checkConntrack(t, true)

	// Near the end, because it takes the free Unbound away.
	l.apply(l.config(commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE))
	base = l.baseline("recursive-again-baseline", false)
	l.killFree(base)

	l.free = startLabUnbound(t, bin, dir, "free", agentunbound.Free)
	l.ready()
	base = l.baseline("attack-baseline", false)
	l.forgedAuthority(base, seen, idU)
	l.forgedUpstream(seen)
	l.apply(l.config(commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE))
	base = l.baseline("delegation-baseline", false)
	l.delegations(base, glue)
	l.connectionFlood(base)
	l.sharedPrefix(base)
	l.authorityRRL(base, seen)
	// The free Unbound starts again: what it learnt of a server that was silent to
	// it is not the next case's.
	l.free.kill()
	l.free = startLabUnbound(t, bin, dir, "free", agentunbound.Free)
	l.ready()
	base = l.baseline("all-together-baseline", false)
	l.allTogether(base, seen, idU, glue)
	l.free.kill()
	l.free = startLabUnbound(t, bin, dir, "free", agentunbound.Free)
	l.ready()

	l.oneAndFive56()

	// Last, because it takes the authorities away.
	l.apply(l.config(commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE))
	l.cutOff(seen, idU)
}

// oneSource is one source of each kind asking free_qps by itself. Each may have a
// tenth of it in each second, whatever it asks.
func (l *floodLab) oneSource(base caseResult) {
	t := l.t
	t.Helper()
	// New names outside the zone of the proven client's: the free Unbound limits its
	// queries per zone, and a flood in that zone would spend the limit the client
	// needs, which is not what this case is about. Past the limit the flood gets
	// SERVFAIL, which counts as past the shares all the same.
	name := func(i int) *dns.Msg { return q(fmt.Sprintf("ok-%d-%s.%s.net", i, randomLabel(), floodBase), dns.TypeA) }
	cookie := l.serverCookie("127.41.0.1")
	var plain, proven, stream floodStats
	start := time.Now()
	l.flooded("recursive-one-source", base, false, func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
		plain.total, proven.total, stream.total = st, st, st
		udpFlood(ctx, t, wg, []net.IP{net.ParseIP("127.40.0.1")}, freeBindAddr, floodFreeQPS, name, &plain)
		udpFlood(ctx, t, wg, []net.IP{net.ParseIP("127.41.0.1")}, freeBindAddr, floodFreeQPS, withCookie(name, cookie), &proven)
		tcpFlood(ctx, t, wg, "127.42.0.1", freeBindAddr, floodFreeQPS, name, &stream)
	})
	// The shares count by wall-clock second. The time taken here is longer than the
	// flood, so the bound is the more generous for it; a source with no share would
	// pass about ten times as many.
	limit := int64(floodFreeQPS/10) * (int64(time.Since(start).Seconds()) + 2)
	for _, one := range []struct {
		name string
		st   *floodStats
	}{{"udp", &plain}, {"udp_cookie", &proven}, {"tcp", &stream}} {
		got := one.st.passed()
		t.Logf("FLOOD case=recursive-one-source source=%s sent=%d passed_the_shares=%d limit=%d tc=%d rcodes=%s",
			one.name, one.st.sent.Load(), got, limit, one.st.tc.Load(), one.st.codes())
		if got == 0 || got > limit {
			t.Errorf("the one %s source got %d answers past the shares, want some and at most %d", one.name, got, limit)
		}
	}
}

// serverCookie is the cookie the node gives src, which proves the source for a
// while.
func (l *floodLab) serverCookie(src string) string {
	t := l.t
	t.Helper()
	m := q("ok-cookie.ctrlzlab", dns.TypeA)
	m.SetEdns0(1232, false)
	m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"})
	c := &dns.Client{Timeout: 5 * time.Second, Dialer: &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(src)}}}
	r, _, err := c.Exchange(m, net.JoinHostPort(l.freeAddr, "53"))
	if err == nil && r.IsEdns0() != nil {
		for _, o := range r.IsEdns0().Option {
			if ck, ok := o.(*dns.EDNS0_COOKIE); ok && len(ck.Cookie) > 16 {
				return ck.Cookie
			}
		}
	}
	t.Fatalf("no server cookie: %v %v", r, err)
	return ""
}

// responseBytes floods one /24 of spoofable sources with a name that has a large
// answer: what reaches them without TC=1 is held to the response limit, 64 KiB a
// second and 256 KiB at once. Without the limit the share alone would let through
// about three times that.
func (l *floodLab) responseBytes(base caseResult) {
	t := l.t
	t.Helper()
	const name = "big-lab.ctrlzlab"
	big := func(int) *dns.Msg {
		m := q(name, dns.TypeTXT)
		m.SetEdns0(4096, false)
		return m
	}
	c := &dns.Client{Net: "tcp", Timeout: 5 * time.Second, Dialer: &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(provenIP)}}}
	if r, _, err := c.Exchange(big(0), net.JoinHostPort(freeBindAddr, "53")); err != nil || len(r.Answer) == 0 {
		t.Fatalf("the large answer: %v %v", r, err)
	}
	var srcs []net.IP
	for i := range 8 {
		srcs = append(srcs, net.IPv4(127, 50, 0, byte(i+1)))
	}
	start := time.Now()
	st := l.flooded("recursive-response-bytes", base, false, func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
		udpFlood(ctx, t, wg, srcs, freeBindAddr, floodRate, big, st)
	})
	// flooded returns after the flood ended and its misses did, so this time is
	// longer than the flood and the bound the more generous for it.
	bound := int64(256<<10) + int64(64<<10)*int64(time.Since(start).Seconds()+1)
	if got := st.bytes.Load(); got > bound || got < 128<<10 || st.tc.Load() == 0 {
		t.Errorf("spoofable sources of one network got %d bytes without TC=1 (bound %d, at least %d expected) and %d TC=1", got, bound, 128<<10, st.tc.Load())
	}
}

// killFree takes the free Unbound away under a flood.
func (l *floodLab) killFree(base caseResult) {
	t := l.t
	t.Helper()
	st := &floodStats{}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	udpFlood(ctx, t, &wg, spoofed(), freeBindAddr, floodRate, randomName, st)
	time.Sleep(2 * time.Second)
	l.free.kill()
	time.Sleep(time.Second)
	r := l.measure(baseTime, false)
	cancel()
	wg.Wait()
	judge(t, "recursive-free-unbound-killed", r, base, st, provenServfail)
}
