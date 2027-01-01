package skew

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"strings"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// The names of the recorded scenario. ZoneName is the DNS zone, the rest are asked about.
const (
	ZoneName  = "dns.example.net"
	PanelName = "panel.example.net"

	NameBlocked = "blocked.example.com"
	NameTheirs  = "theirs.example.com"
	NameAllowed = "allowed.example.com"
	NameLater   = "later.example.com" // blocked only by the entry a test applies in the probation

	UpstreamIP = "93.184.216.34" // what the stand-in for Unbound answers for every name
	ProxyIP    = "8.8.4.4"       // the advertised proxy address, which a branded block answers
)

// The Endpoints of the record. Each shows one kind of state that must survive: two that filter
// different names, one that is hard disabled, and one the hub has revoked.
const (
	EndpointOne      byte = 1
	EndpointTwo      byte = 2
	EndpointDisabled byte = 3
	EndpointRevoked  byte = 4
)

// Endpoints lists them.
func Endpoints() []byte { return []byte{EndpointOne, EndpointTwo, EndpointDisabled, EndpointRevoked} }

// EndpointID is the 16 byte id of Endpoint n.
func EndpointID(n byte) []byte { return bytes.Repeat([]byte{n}, 16) }

// RID is the resolver id of Endpoint n, a test value of the right shape.
func RID(n byte) string { return strings.Repeat(string(rune('a'+n)), 26) }

// Token is the DoH token of Endpoint n, a test value of the right shape.
func Token(n byte) string { return strings.Repeat(string(rune('a'+n)), 32) }

// VerifyLabel keeps a resolver id out of any test name.
func VerifyLabel(s string) string {
	h := sha256.Sum256([]byte(s))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:10]))
}

// Question is one query of the scenario: an Endpoint, a name, and the transport.
type Question struct {
	Endpoint byte   `json:"endpoint"`
	Name     string `json:"name"`
	Via      string `json:"via"` // "dot", "doh" or "plain"
}

// Key names the question in a map of answers.
func (q Question) Key() string { return RID(q.Endpoint)[:1] + "/" + q.Name + "/" + q.Via }

// Questions are what the record asked N-1 and what a test asks this release.
func Questions() []Question {
	var out []Question
	for _, ep := range Endpoints() {
		for _, n := range []string{NameBlocked, NameTheirs, NameAllowed, NameLater} {
			out = append(out, Question{ep, n, "dot"})
		}
	}
	// The token is hashed in the Endpoint record and the source address is a claim of the image:
	// both are read from state, so each transport is asked at least once per filtering Endpoint.
	for _, ep := range []byte{EndpointOne, EndpointTwo} {
		for _, n := range []string{NameBlocked, NameTheirs} {
			out = append(out, Question{ep, n, "doh"}, Question{ep, n, "plain"})
		}
	}
	return out
}

// AgentConf is /etc/ctrlz/agent.conf of the recorded node, with the loopback address the test
// binds.
const AgentConf = "# Written by the install (p4-nodes 4.2); read by the agent and by dns.\n" +
	"hub=hub.test\n" +
	"dns_bind_ip=127.0.0.1\n" +
	"dns_advertised_ip=8.8.8.8\n" +
	"proxy_bind_ip=127.0.0.1\n" +
	"proxy_advertised_ip=" + ProxyIP + "\n"

// NodeConfig is the NodeConfig of the recorded node at a version.
func NodeConfig(version uint64) (*hubv1.NodeConfig, error) {
	spool, err := SpoolPublicKey()
	if err != nil {
		return nil, err
	}
	return &hubv1.NodeConfig{
		Version: version, DnsBindIp: []byte{127, 0, 0, 1}, DnsAdvertisedIp: []byte{8, 8, 8, 8},
		ProxyBindIp: []byte{127, 0, 0, 1}, ProxyAdvertisedIp: []byte{8, 8, 4, 4},
		Zones: []string{ZoneName}, PanelHostnames: []string{PanelName},
		Mode: commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE, SpoolPublicKey: spool,
	}, nil
}
