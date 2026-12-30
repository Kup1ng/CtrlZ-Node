package querypath_test

// The DNS cookie secret lives in memory only (SC 8a.3, p4-nodes 7.2). A random one
// cannot be searched for, so dns is given a jar with a secret the test knows, serves
// cookies under it through the real agent and the real dns role, and everything the
// node wrote or sent is read for it.
//
// Linux only, like e2e_test.go.

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/cookie"
	"github.com/Kup1ng/CtrlZ-Node/internal/dnsrole"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
	"github.com/Kup1ng/CtrlZ-Node/internal/testsink"
)

// Mutations: the jar's secret is written to a file of the node, put in a message to
// the hub (the Control stream or a telemetry batch), an alert or a command, or
// printed; dns makes its own jar in place of the one given,
// which would leave this test searching for a secret nothing holds.
func TestTheCookieSecretReachesNoFileAndNoHubMessage(t *testing.T) {
	n := newNode(t)
	secret := [32]byte(storetest.RandomSecret(t, 32))
	fu := newFakeUnbound(t, "127.0.0.1", 0, ipV1)
	d1, h1 := profile(t, blockedName)
	ep1, cl1 := endpoint(1, h1)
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
	_ = s.Send(nodeConfigMsg(nodeConfig(1, commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE)))
	_ = s.Send(headNotice(1))
	if _, err := s.Wait(60*time.Second, func(m *hubv1.NodeMessage) bool { return m.GetApplyResult().GetSeq() == 1 && m.GetApplyResult().Ok }); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "the NodeConfig", func() bool { return lastNodeVersion(s) == 1 })
	_ = s.Send(n.certBundleMsg())
	eventually(t, 30*time.Second, "the zone key", func() bool { return n.keyFiles() >= 1 })
	n.startDNSWith(fu.addr, func(dc *dnsrole.Config) { dc.Cookies = cookie.NewWithSecret(secret) })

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

	// Both processes end, so that what they write on the way out is there too.
	n.dnsCancel()
	<-n.dnsDone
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
