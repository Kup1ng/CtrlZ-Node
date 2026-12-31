package proxylab

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"
)

// The exits of the lab that are not plain SOCKS (p4b-proxy 15.6, 15.7). They are built here, with
// no build tag, so that the node's own allow list reads each of them in the ordinary job: a fragment
// the node would refuse, or one it would not treat as stateful, would otherwise show only after the
// lab has run for half an hour, and in the second case as a pass that proves nothing about a drain.
//
// Every one that speaks TLS pins the lab's CA (authority.pin): the pinned Xray does not read the
// host's trust store, so installing the CA on the node does nothing for an exit.

// vlessTLSFragment is an exit over TLS on 443 of ip.
func vlessTLSFragment(ip, serverName, uuid, pin string) string {
	return fmt.Sprintf(`{"outbounds":[{"protocol":"vless","settings":{"address":"%s","port":443,"id":"%s","encryption":"none"},`+
		`"streamSettings":{"method":"raw","security":"tls","tlsSettings":{"serverName":"%s","pinnedPeerCertSha256":"%s"}}}]}`,
		ip, uuid, serverName, pin)
}

// xhttpFragment is an exit over xhttp whose one alpn makes the client speak HTTP/1.1. It is over
// TLS because the release refuses vless with neither TLS nor encryption to a public address, which
// the allow list does not see.
func xhttpFragment(ip string, port int, serverName, uuid, pin string) string {
	return fmt.Sprintf(`{"outbounds":[{"protocol":"vless","settings":{"address":"%s","port":%d,"id":"%s","encryption":"none"},`+
		`"streamSettings":{"method":"xhttp","security":"tls","tlsSettings":{"serverName":"%s","alpn":["http/1.1"],`+
		`"pinnedPeerCertSha256":"%s"},"xhttpSettings":{"path":"/x"}}}]}`, ip, port, uuid, serverName, pin)
}

// xhttpH3Fragment is an exit over xhttp with h3, whose QUIC session outlives the handler.
func xhttpH3Fragment(ip string, port int, serverName, uuid, pin string) string {
	return fmt.Sprintf(`{"outbounds":[{"protocol":"vless","settings":{"address":"%s","port":%d,"id":"%s","encryption":"none"},`+
		`"streamSettings":{"method":"xhttp","security":"tls","tlsSettings":{"serverName":"%s","alpn":["h3"],`+
		`"pinnedPeerCertSha256":"%s"},"xhttpSettings":{"path":"/h3"}}}]}`, ip, port, uuid, serverName, pin)
}

func hysteriaFragment(ip string, port int, serverName, auth, pin string) string {
	return fmt.Sprintf(`{"outbounds":[{"protocol":"hysteria","settings":{"version":2,"address":"%s","port":%d},`+
		`"streamSettings":{"method":"hysteria","security":"tls","tlsSettings":{"serverName":"%s","alpn":["h3"],`+
		`"pinnedPeerCertSha256":"%s"},"hysteriaSettings":{"version":2,"auth":"%s"}}}]}`, ip, port, serverName, pin, auth)
}

// wireguardFragment keeps the tunnel talking every keepAlive seconds, so that the server's side
// shows which devices are alive.
func wireguardFragment(secretKey, serverKey, endpoint string, keepAlive int) string {
	return fmt.Sprintf(`{"outbounds":[{"protocol":"wireguard","settings":{"secretKey":"%s","address":["10.9.0.2/32"],`+
		`"peers":[{"publicKey":"%s","endpoint":"%s","allowedIPs":["0.0.0.0/0"],"keepAlive":%d}]}}]}`,
		secretKey, serverKey, endpoint, keepAlive)
}

// Mutations it catches: a fragment with a key the list does not name; an xhttp exit without its h3
// alpn, which the node would then change live, with no rebuild and no drain to judge; a TLS exit
// with no pin, which the pinned Xray cannot verify.
func TestTheExitFragmentsAreWhatTheCasesNeed(t *testing.T) {
	const uuid = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	pin := strings.Repeat("ab", 32)
	tbl := xrayschema.Newest()
	for name, c := range map[string]struct {
		fragment      string
		stateful, tls bool
	}{
		"vless over tls":      {vlessTLSFragment("11.92.0.36", "vless.lab", uuid, pin), false, true},
		"xhttp over http/1.1": {xhttpFragment("11.92.0.32", 8080, "xhttp.lab", uuid, pin), false, true},
		"xhttp over h3":       {xhttpH3Fragment("11.92.0.35", 443, "h3.lab", uuid, pin), true, true},
		"hysteria":            {hysteriaFragment("11.92.0.34", 443, "hy.lab", "labauth", pin), true, true},
		"wireguard":           {wireguardFragment(key, key, "11.92.0.33:51820", 5), true, false},
	} {
		res := tbl.Check([]byte(c.fragment), nil)
		if len(res.Rejected) != 0 || len(res.Warnings) != 0 {
			t.Errorf("%s: the allow list rejects %v and warns of %v", name, res.Rejected, res.Warnings)
			continue
		}
		if got := tbl.Stateful([]byte(c.fragment)); got != c.stateful {
			t.Errorf("%s: stateful is %v, the case needs %v", name, got, c.stateful)
		}
		pinned := strings.Contains(c.fragment, `"security":"tls"`) && strings.Contains(c.fragment, `"pinnedPeerCertSha256":"`+pin+`"`)
		if c.tls && !pinned {
			t.Errorf("%s: the exit does not speak TLS with the lab's CA pinned", name)
		}
	}
}
