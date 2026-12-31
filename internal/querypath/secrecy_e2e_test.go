package querypath_test

// The DNS cookie secret lives in memory only (SC 8a.3, p4-nodes 7.2). A random one
// cannot be searched for, so dns is given a jar with a secret the test knows, serves
// cookies under it through the real agent and the real dns role, and everything the
// node wrote or sent is read for it.
//
// The analytics recorder is on, under a spool key the test holds: its log and
// counters batches are sealed to that key, so they are opened and searched row by
// row, since a byte search of the sealed bytes could find nothing (NL2-2).
//
// Linux only, like e2e_test.go.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/spool"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/cookie"
	"github.com/Kup1ng/CtrlZ-Node/internal/dnsrole"
	"github.com/Kup1ng/CtrlZ-Node/internal/querypath"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
	"github.com/Kup1ng/CtrlZ-Node/internal/testsink"
)

// Mutations: the jar's secret is written to a file of the node, put in a message to
// the hub (the Control stream or a telemetry batch, inside the sealed rows and
// counters too), an alert or a command, or printed; dns makes its own jar in place of the one given,
// which would leave this test searching for a secret nothing holds.
func TestTheCookieSecretReachesNoFileAndNoHubMessage(t *testing.T) {
	n := newNode(t)
	secret := [32]byte(storetest.RandomSecret(t, 32))
	fu := newFakeUnbound(t, "127.0.0.1", 0, ipV1)
	d1, h1 := profile(t, blockedName)
	ep1, cl1 := endpoint(1, h1)
	// Full, so that the recorder keeps a row of the query and not only counts.
	ep1.AnalyticsLevel = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL
	spoolKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n.addEntry([][]byte{d1}, &policyv1.ConfigEntry{
		PutEndpoints: []*policyv1.EndpointRecord{ep1}, PutClaims: []*policyv1.ClaimRecord{cl1}, PairTable: storetest.Table(3, 0),
	})

	sinks := testsink.Start(t)
	// A sink that is not redirected would make the search of the output pass for ever.
	sinks.Control(t)
	n.startAgent()
	s, err := n.hub.NextSession(15 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Send(serverTime())
	nc := nodeConfig(1, commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE)
	nc.SpoolPublicKey = spoolKey.PublicKey().Bytes()
	_ = s.Send(nodeConfigMsg(nc))
	_ = s.Send(headNotice(1))
	if _, err := s.Wait(60*time.Second, func(m *hubv1.NodeMessage) bool { return m.GetApplyResult().GetSeq() == 1 && m.GetApplyResult().Ok }); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "the NodeConfig", func() bool { return lastNodeVersion(s) == 1 })
	_ = s.Send(n.certBundleMsg())
	eventually(t, 30*time.Second, "the zone key", func() bool { return n.keyFiles() >= 1 })
	n.startDNSWith(fu.addr, func(dc *dnsrole.Config) {
		dc.Cookies = cookie.NewWithSecret(secret)
		dc.Build = querypath.Factory(querypath.Options{LocalUnbound: netip.MustParseAddrPort(fu.addr), IntervalUnit: 200 * time.Millisecond, Analytics: true})
	})

	c := &clients{n: n}
	var server []byte
	eventually(t, 30*time.Second, "an answer with a server cookie", func() bool {
		r, err := c.udpCookie("127.0.0.1", q(allowedName, dns.TypeA))
		if err != nil || !hasA(r, ipV1) || r.IsEdns0() == nil {
			return false
		}
		for _, o := range r.IsEdns0().Option {
			if ck, ok := o.(*dns.EDNS0_COOKIE); ok {
				server, _ = hex.DecodeString(ck.Cookie)
			}
		}
		return len(server) > cookie.ClientLen
	})
	// The control: the cookie dns sent was made under this very secret.
	if !cookie.NewWithSecret(secret).Verify(server[:cookie.ClientLen], server[cookie.ClientLen:], netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("dns did not make its cookie with the secret it was given")
	}
	// An identified query as well, so that the node has activity of an Endpoint to
	// report: what goes to the hub beside the Control stream is searched too.
	eventually(t, 30*time.Second, "an identified answer over DoT", func() bool {
		r, err := c.dot(rid(1)+"."+zoneName, q(allowedName, dns.TypeA))
		return err == nil && hasA(r, ipV1)
	})
	eventually(t, 30*time.Second, "an activity batch at the hub", func() bool { return len(n.hub.Activity()) > 0 })
	beats := len(s.Messages())
	eventually(t, 10*time.Second, "heartbeats after the query", func() bool { return len(s.Messages()) > beats+2 })

	// Both processes end, so that what they write on the way out is there too. dns goes
	// first: its recorder seals the window and the rows in progress as it ends, and the
	// agent sends them.
	n.dnsCancel()
	<-n.dnsDone
	eventually(t, 30*time.Second, "a sealed log batch and a sealed counters batch at the hub", func() bool {
		return len(n.hub.Logs()) > 0 && slices.ContainsFunc(n.hub.Counters(), func(b *telemetryv1.CountersBatch) bool { return len(b.Sealed) > 0 })
	})
	n.stopAgent()
	sinks.Stop()

	var sent bytes.Buffer
	var toHub []proto.Message
	for _, m := range s.Messages() {
		toHub = append(toHub, m)
	}
	for _, m := range n.hub.Counters() {
		toHub = append(toHub, m)
	}
	for _, m := range n.hub.Logs() {
		toHub = append(toHub, m)
	}
	for _, m := range n.hub.Activity() {
		toHub = append(toHub, m)
	}
	for _, code := range n.alerts.Codes() {
		sent.WriteString(code + " " + n.alerts.Last(code) + "\n")
	}
	toHub = append(toHub, openBatches(t, spoolKey.Bytes(), n.hub.Logs(), n.hub.Counters())...)
	for _, m := range toHub {
		b, err := proto.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		sent.Write(b)
	}
	for _, b := range n.files.M {
		sent.Write(b)
	}
	sent.WriteString(strings.Join(n.runner.Lines(), "\n"))
	for _, call := range n.runner.Calls() {
		sent.Write(call.Stdin)
	}
	sent.Write(sinks.Bytes())
	for name, form := range map[string][]byte{
		"raw": secret[:], "hex": []byte(hex.EncodeToString(secret[:])), "HEX": []byte(strings.ToUpper(hex.EncodeToString(secret[:]))),
		"base64": []byte(base64.RawStdEncoding.EncodeToString(secret[:])), "base64url": []byte(base64.RawURLEncoding.EncodeToString(secret[:])),
	} {
		if bytes.Contains(sent.Bytes(), form) {
			t.Errorf("the cookie secret (%s) is in a hub message, a command, a system file or the output", name)
		}
		if storetest.Contains(t, n.dir, form) {
			t.Errorf("the cookie secret (%s) is in a file of the node", name)
		}
	}
}

// openBatches is every row and counter inside the sealed batches, opened as the hub
// opens them. It fails when either kind holds nothing: a search of an empty list
// passes whatever the node did.
func openBatches(t *testing.T, key []byte, logs []*telemetryv1.LogBatch, counters []*telemetryv1.CountersBatch) []proto.Message {
	t.Helper()
	o, err := spool.NewOpener(key)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	var out []proto.Message
	var rows, counts int
	for _, b := range logs {
		l, err := o.OpenLogs(b)
		if err != nil {
			t.Fatal(err)
		}
		for l.Next() {
			out = append(out, proto.Clone(l.Row()))
			rows++
		}
		if l.Err() != nil {
			t.Fatal(l.Err())
		}
	}
	for _, b := range counters {
		// The free path's batches and the markers of a lost window carry nothing sealed.
		if len(b.Sealed) == 0 {
			continue
		}
		c, err := o.OpenCounters(b)
		if err != nil {
			t.Fatal(err)
		}
		for c.Next() {
			if x := c.Counter(); x != nil {
				out = append(out, proto.Clone(x))
			} else {
				out = append(out, proto.Clone(c.Category()))
			}
			counts++
		}
		if c.Err() != nil {
			t.Fatal(c.Err())
		}
	}
	if rows == 0 || counts == 0 {
		t.Fatalf("the sealed batches hold %d log rows and %d counters; the search needs both", rows, counts)
	}
	return out
}
