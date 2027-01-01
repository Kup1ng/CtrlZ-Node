package querypath_test

// A7 of p5-analytics 11.2 (D55), the node's half: a query with no identity, on any
// transport and either Plain address, leaves no spool file, no log batch and no
// counter of an account. Only the free counters move. It runs on the real agent, the
// real dns role, the real recorder on the real spool directory and the real upload
// to the stand-in hub, so a mistake in any of those joins shows.
//
// Linux only, like e2e_test.go.

import (
	"crypto/ecdh"
	"crypto/rand"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/dnsrole"
	"github.com/Kup1ng/CtrlZ-Node/internal/querypath"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// spoolFiles is every file of the node's analytics spool, the refused ones included.
func spoolFiles(t *testing.T, root string) []string {
	t.Helper()
	spool := filepath.Join(root, "spool")
	// Without the directories the walk would find nothing whatever the recorder did.
	for _, d := range []string{"log", "cnt"} {
		if _, err := os.Stat(filepath.Join(spool, d)); err != nil {
			t.Fatalf("the spool directory %s: %v", d, err)
		}
	}
	var out []string
	err := filepath.WalkDir(spool, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out = append(out, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Mutations (mutants.yaml, rule a7): the recorder is called for a query with no
// identity, with an empty Endpoint; the free counter is not raised. Also caught: a
// stranger's query is reported as activity, reaches an Unbound it must not, or is
// identified by the claim of its source address on an encrypted transport.
func TestAStrangersQueryLeavesNoTraceOnAnyTransport(t *testing.T) {
	n := newNode(t)
	idU := newFakeUnbound(t, "127.0.0.1", 0, ipV1)
	freeU := newFakeUnbound(t, "127.0.0.1", 0, ipFree)

	d1, h1 := profile(t, blockedName)
	ep1, cl1 := endpoint(1, h1)
	// Full, so that the control writes a row as well as counts.
	ep1.AnalyticsLevel = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL
	n.addEntry([][]byte{d1}, &policyv1.ConfigEntry{
		PutEndpoints: []*policyv1.EndpointRecord{ep1}, PutClaims: []*policyv1.ClaimRecord{cl1}, PairTable: storetest.Table(3, 0),
		FreeDns: &policyv1.FreeDns{Enabled: true, Qps: 1000, Version: 5},
	})
	spoolKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	n.startAgent()
	s, err := n.hub.NextSession(15 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Send(serverTime())
	nc := freeNodeConfig(1, commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE)
	// Without a spool key the recorder writes no row at all, and "no file" would prove nothing.
	nc.SpoolPublicKey = spoolKey.PublicKey().Bytes()
	_ = s.Send(nodeConfigMsg(nc))
	_ = s.Send(headNotice(1))
	if _, err := s.Wait(60*time.Second, func(m *hubv1.NodeMessage) bool { return m.GetApplyResult().GetSeq() == 1 && m.GetApplyResult().Ok }); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "the NodeConfig", func() bool { return lastNodeVersion(s) == 1 })
	_ = s.Send(clearRoleMsg(nc))
	_ = s.Send(n.certBundleMsg())
	eventually(t, 30*time.Second, "the zone key", func() bool { return n.keyFiles() >= 1 })

	startDNS := func() {
		n.startDNSWith(idU.addr, func(dc *dnsrole.Config) {
			dc.Build = querypath.Factory(querypath.Options{
				LocalUnbound: netip.MustParseAddrPort(idU.addr), IntervalUnit: 200 * time.Millisecond, Analytics: true,
				Free:    querypath.FreeOptions{Unbound: netip.MustParseAddrPort(freeU.addr)},
				OnBuilt: func(j *querypath.Join) { n.join = j },
			})
		})
	}
	// stopDNS ends the role: the recorder writes the window and the batch in progress as it
	// ends, so what it held in memory is on disk or at the hub afterwards.
	stopDNS := func() { n.dnsCancel(); <-n.dnsDone }
	startDNS()

	c := &clients{n: n}
	fc := c.free()
	const stranger = "127.0.0.9" // no claim, not a node

	// 1. Strangers only. On FREE_IP they are served, by the free Unbound alone.
	eventually(t, 90*time.Second, "a free answer over TCP", func() bool {
		r, err := fc.tcp(stranger, q("a7-free-tcp.example.net", dns.TypeA))
		return err == nil && hasA(r, ipFree)
	})
	if r, err := fc.udp(stranger, q("a7-free-udp.example.net", dns.TypeA)); err != nil || !hasA(r, ipFree) {
		t.Fatalf("free over UDP: %v %v", r, err)
	}
	// Everywhere else they are refused. A transport that gave no answer at all would
	// leave no trace for the wrong reason, so each must show its own refusal.
	refused := func(what, name string, ask func(*dns.Msg) (*dns.Msg, error)) {
		t.Helper()
		var r *dns.Msg
		var err error
		eventually(t, 30*time.Second, "a reply over "+what, func() bool {
			r, err = ask(q(name, dns.TypeA))
			return err == nil
		})
		if r.Rcode != dns.RcodeRefused || len(r.Answer) != 0 {
			t.Fatalf("a stranger over %s was not refused: rcode %d, %d answers", what, r.Rcode, len(r.Answer))
		}
		if idU.asked(name) != 0 || freeU.asked(name) != 0 {
			t.Fatalf("a refused query over %s reached an Unbound", what)
		}
	}
	refused("UDP on DNS_IP", "a7-udp.example.net", func(m *dns.Msg) (*dns.Msg, error) { return c.udp(stranger, m) })
	refused("TCP on DNS_IP", "a7-tcp.example.net", func(m *dns.Msg) (*dns.Msg, error) { return c.tcp(stranger, m) })
	// A name with no rid is served a certificate and refused. The source address holds
	// Endpoint 1's claim, which an encrypted query must not use.
	sni := "x." + zoneName
	refused("DoT", "a7-dot.example.net", func(m *dns.Msg) (*dns.Msg, error) { return c.dot(sni, m) })
	refused("DoQ", "a7-doq.example.net", func(m *dns.Msg) (*dns.Msg, error) { return c.doq(sni, m) })
	// A rid no Endpoint has gets no certificate (SC 3.3, R7), so no query at all.
	if _, err := c.dot(rid(9)+"."+zoneName, q("a7-dot-unknown.example.net", dns.TypeA)); err == nil {
		t.Fatal("DoT under an unknown rid was answered")
	}
	if _, err := c.doq(rid(9)+"."+zoneName, q("a7-doq-unknown.example.net", dns.TypeA)); err == nil {
		t.Fatal("DoQ under an unknown rid was answered")
	}
	for _, h := range []struct {
		name string
		tr   listen.Transport
		h2   bool
	}{{"doh-h2", listen.DoH, true}, {"doh-http1", listen.DoH, false}, {"doh3", listen.DoH3, true}} {
		for who, at := range map[string][2]string{
			"no-token":    {"/", zoneName},
			"unknown-rid": {"/" + tok(9), rid(9) + "." + zoneName},
		} {
			name := "a7-" + h.name + "-" + who + ".example.net"
			status := 0
			eventually(t, 30*time.Second, "a reply over "+h.name, func() bool {
				st, _, err := c.doh(h.tr, h.h2, "x."+zoneName, at[0], at[1], q(name, dns.TypeA))
				status = st
				return err == nil
			})
			if status != 404 || idU.asked(name) != 0 || freeU.asked(name) != 0 {
				t.Fatalf("a stranger over %s (%s): http %d", h.name, who, status)
			}
		}
	}

	// The free counters reach the hub. The role hands them to the agent once a second and
	// the agent seals a bucket when its clock passes it, so wait, then move the clock on.
	time.Sleep(2500 * time.Millisecond)
	n.clock.Advance(5 * time.Minute)
	var answered map[commonv1.Protocol]uint64
	var other []string
	tally := func() {
		answered, other = map[commonv1.Protocol]uint64{}, nil
		seen := map[uint64]bool{} // a batch sent again has the same id
		for _, b := range n.hub.Counters() {
			if seen[b.BatchId] {
				continue
			}
			seen[b.BatchId] = true
			for _, f := range b.Free {
				switch f.Outcome {
				case telemetryv1.FreeOutcome_FREE_OUTCOME_ANSWERED:
					// A first try can meet a free resolver not built yet (SERVFAIL), so only
					// the answers the clients got are counted, one each.
					if f.Rcode == dns.RcodeSuccess {
						answered[f.Protocol] += f.Count
					}
				case telemetryv1.FreeOutcome_FREE_OUTCOME_OFF, telemetryv1.FreeOutcome_FREE_OUTCOME_NOT_CAUGHT_UP:
					// The first tries, before the agent's facts allowed the free path.
				default:
					other = append(other, f.Outcome.String())
				}
			}
		}
	}
	eventually(t, 30*time.Second, "the free counters of both transports", func() bool {
		tally()
		return answered[commonv1.Protocol_PROTOCOL_UDP] > 0 && answered[commonv1.Protocol_PROTOCOL_TCP] > 0
	})
	if len(answered) != 2 || answered[commonv1.Protocol_PROTOCOL_UDP] != 1 || answered[commonv1.Protocol_PROTOCOL_TCP] != 1 || len(other) != 0 {
		t.Fatalf("free counters: answered %v, other outcomes %v", answered, other)
	}

	// Nothing else exists, before the agent could have sent a file away and after.
	noTrace := func() {
		t.Helper()
		if f := spoolFiles(t, n.cfg.Root); len(f) != 0 {
			t.Fatalf("strangers left %d spool files", len(f))
		}
		if l := len(n.hub.Logs()); l != 0 {
			t.Fatalf("strangers left %d log batches", l)
		}
		for _, b := range n.hub.Counters() {
			// A sealed batch holds counters of an account; a batch with no free item
			// that is not sealed is the marker of a window that was lost.
			if len(b.Sealed) != 0 || len(b.Free) == 0 {
				t.Fatal("strangers left a counters batch other than the free one")
			}
		}
		for _, b := range n.hub.Activity() {
			if len(b.Entries) != 0 || len(b.DroppedEndpoints) != 0 || b.DroppedMore {
				t.Fatal("strangers left the activity of an Endpoint")
			}
		}
	}
	stopDNS()
	noTrace()
	time.Sleep(3 * time.Second) // more than the upload's pace of one batch in 2 s
	noTrace()

	// 2. The control: one identified Endpoint does write, so the checks above could
	// have seen a file.
	startDNS()
	const control = allowedName
	eventually(t, 60*time.Second, "an identified answer over DoT", func() bool {
		r, err := c.dot(rid(1)+"."+zoneName, q(control, dns.TypeA))
		return err == nil && hasA(r, ipV1)
	})
	stopDNS()
	sealed := func() (out []*telemetryv1.CountersBatch) {
		for _, b := range n.hub.Counters() {
			if len(b.Sealed) != 0 {
				out = append(out, b)
			}
		}
		return out
	}
	eventually(t, 30*time.Second, "the control's log and counters batches", func() bool {
		return len(n.hub.Logs()) > 0 && len(sealed()) > 0
	})
	// Every row and counter is Endpoint 1's: nothing of a stranger was held back in
	// memory to be written later.
	want := string(ep1.EndpointId)
	for _, m := range openBatches(t, spoolKey.Bytes(), n.hub.Logs(), sealed()) {
		e, ok := m.(interface{ GetEndpointId() []byte })
		if !ok || string(e.GetEndpointId()) != want {
			t.Fatalf("a %T that is not Endpoint 1's", m)
		}
	}
}
