package skew

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"strings"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

const (
	ZoneName  = "dns.example.net"
	PanelName = "panel.example.net"

	NameBlocked = "blocked.example.com"
	NameTheirs  = "theirs.example.com"
	NameAllowed = "allowed.example.com"
	NameLater   = "later.example.com"

	UpstreamIP = "93.184.216.34"
	ProxyIP    = "8.8.4.4"
)

const (
	EndpointOne      byte = 1
	EndpointTwo      byte = 2
	EndpointDisabled byte = 3
	EndpointRevoked  byte = 4
)

func Endpoints() []byte { return []byte{EndpointOne, EndpointTwo, EndpointDisabled, EndpointRevoked} }

func EndpointID(n byte) []byte { return bytes.Repeat([]byte{n}, 16) }

func RID(n byte) string { return strings.Repeat(string(rune('a'+n)), 26) }

func Token(n byte) string { return strings.Repeat(string(rune('a'+n)), 32) }

func VerifyLabel(s string) string {
	h := sha256.Sum256([]byte(s))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:10]))
}

type Question struct {
	Endpoint byte   `json:"endpoint"`
	Name     string `json:"name"`
	Via      string `json:"via"`
}

func (q Question) Key() string { return RID(q.Endpoint)[:1] + "/" + q.Name + "/" + q.Via }

func Questions() []Question {
	var out []Question
	for _, ep := range Endpoints() {
		for _, n := range []string{NameBlocked, NameTheirs, NameAllowed, NameLater} {
			out = append(out, Question{ep, n, "dot"})
		}
	}

	for _, ep := range []byte{EndpointOne, EndpointTwo} {
		for _, n := range []string{NameBlocked, NameTheirs} {
			out = append(out, Question{ep, n, "doh"}, Question{ep, n, "plain"})
		}
	}
	return out
}

const AgentConf = "# Written by the install (p4-nodes 4.2); read by the agent and by dns.\n" +
	"hub=hub.test\n" +
	"dns_bind_ip=127.0.0.1\n" +
	"dns_advertised_ip=8.8.8.8\n" +
	"proxy_bind_ip=127.0.0.1\n" +
	"proxy_advertised_ip=" + ProxyIP + "\n"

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
