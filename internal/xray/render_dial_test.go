package xray

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"
)

// renderedOutbounds is what reaches Xray of one config: the main outbound of the slot's file and
// of a live add. Both are written by the same renderer and both are what the binary is given.
func renderedOutbounds(t *testing.T, frag []byte) map[string]map[string]any {
	t.Helper()
	b := baseInput{Slot: "a", APISock: "/run/x/api.sock", Unbound: "127.0.0.10:5300", Blocked: blockedRanges(nil)}
	rec := runRec{ID: strings.Repeat("0b", 16), Gen: 1, Port: FirstPort, Outs: 1, Frag: frag}
	slot, err := slotConfig(b, []runRec{rec})
	if err != nil {
		t.Fatal(err)
	}
	ado, _, _, err := addCalls(b, rec)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for name, text := range map[string][]byte{"the slot's file": slot, "a live add": ado} {
		var cfg struct {
			Outbounds []map[string]any `json:"outbounds"`
		}
		if err := json.Unmarshal(text, &cfg); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, o := range cfg.Outbounds {
			if o["tag"] == outTag(rec.ID, rec.Gen, 0) {
				out[name] = o
			}
		}
		if out[name] == nil {
			t.Fatalf("%s holds no outbound of the config", name)
		}
	}
	return out
}

// forcesIPv4 asserts that a stream configuration has one sockopt, under the one spelling that a
// later key cannot override, and that it sends names to the built-in DNS client.
func forcesIPv4(t *testing.T, where string, stream any) {
	t.Helper()
	m, ok := stream.(map[string]any)
	if !ok {
		t.Errorf("%s: no stream configuration", where)
		return
	}
	n := 0
	for k := range m {
		if strings.EqualFold(k, "sockopt") {
			n++
		}
	}
	so, _ := m["sockopt"].(map[string]any)
	if n != 1 || so["domainStrategy"] != "ForceIPv4" {
		t.Errorf("%s: %d sockopt keys, sockopt %v; want one that says ForceIPv4", where, n, so)
	}
}

// A wireguard outbound opens its socket with DialSystem and the sockopt of its streamSettings
// (proxy/wireguard/client.go of the pinned release). With none, the name of its endpoint goes to
// the host resolver, which the guard of 5.5 cuts (XCB-1).
//
// Mutation: leaving wireguard out of the added sockopt, as if it had no streamSettings.
func TestAWireGuardExitAsksTheBuiltInResolver(t *testing.T) {
	wg := `{"protocol":"wireguard","settings":{"secretKey":"` + key32() + `","address":["10.0.0.2/32"],"noKernelTun":true,` +
		`"peers":[{"publicKey":"` + key32() + `","endpoint":"wg.example.com:51820","allowedIPs":["0.0.0.0/0"]}]}`
	// The normal form of a paste with no streamSettings, which is the ordinary wireguard exit.
	for name, frag := range map[string]string{
		"no streamSettings":             string(mustNormalize(t, `{"outbounds":[`+wg+`}]}`)),
		"streamSettings and no sockopt": `{"outbounds":[` + wg + `,"streamSettings":{}}]}`,
		"a sockopt of its own":          `{"outbounds":[` + wg + `,"streamSettings":{"sockopt":{"domainStrategy":"UseIP"}}}]}`,
		"a null sockopt":                `{"outbounds":[` + wg + `,"streamSettings":{"SockOpt":null}}]}`,
	} {
		for where, o := range renderedOutbounds(t, []byte(frag)) {
			forcesIPv4(t, name+", "+where, o["streamSettings"])
		}
	}
}

// A wireguard outbound with an IPv6 address inside its tunnel asks AAAA and dials IPv6 first, past
// domainStrategy and the dns section, so the node takes those addresses out (7.4). The release's
// default for a missing list holds one too.
//
// Mutations: the list left as pasted; a list of IPv6 alone emptied; a missing list left to the
// release's default; an IPv4-mapped entry counted as IPv4.
func TestAWireGuardTunnelIsKeptToIPv4(t *testing.T) {
	peers := `"noKernelTun":true,"peers":[{"publicKey":"` + key32() + `","endpoint":"203.0.113.9:51820",` +
		`"allowedIPs":["0.0.0.0/0","::/0"]}]`
	for name, c := range map[string]struct {
		address string // the member as the fragment holds it, with its comma
		want    []string
	}{
		"both families":  {`"address":["10.0.0.2/32","fd00::2/128"],`, []string{"10.0.0.2/32"}},
		"IPv6 first":     {`"address":["fd00::2","fd00::3/128","10.0.0.2"],`, []string{"10.0.0.2"}},
		"a mapped entry": {`"address":["::ffff:10.0.0.3","10.0.0.2/32"],`, []string{"10.0.0.2/32"}},
		"IPv4 alone":     {`"address":["10.0.0.2/32","10.0.0.3"],`, []string{"10.0.0.2/32", "10.0.0.3"}},
		"IPv6 alone":     {`"address":["fd00::2/128"],`, []string{"fd00::2/128"}},
		"not an address": {`"address":["10.0.0.2/32","nonsense","fd00::2"],`, []string{"10.0.0.2/32", "nonsense"}},
		"no address":     {``, []string{"10.0.0.1"}},
		"a null address": {`"address":null,`, []string{"10.0.0.1"}},
		"another casing": {`"Address":["10.0.0.2/32","fd00::2/128"],`, []string{"10.0.0.2/32"}},
		// Xray takes it as a tunnel with no address, not as a missing list: left as pasted.
		"an empty list": {`"address":[],`, []string{}},
	} {
		frag := `{"outbounds":[{"protocol":"wireguard","settings":{"secretKey":"` + key32() + `",` + c.address + peers + `}}]}`
		for where, o := range renderedOutbounds(t, []byte(frag)) {
			st, _ := o["settings"].(map[string]any)
			got := []string{}
			for k, v := range st {
				if !strings.EqualFold(k, "address") {
					continue
				}
				list, _ := v.([]any)
				for _, e := range list {
					s, _ := e.(string)
					got = append(got, s)
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("%s, %s: address %q, want %q", name, where, got, c.want)
			}
		}
	}
}

// xhttp's downloadSettings is a second stream configuration with a dial of its own, which takes
// the outer sockopt only with "penetrate" (splithttp/dialer.go). Without one of its own the name
// of the download server goes to the host resolver (XCB-2). An admin can accept the key, in
// xhttpSettings or in its extra, and the loader reads it in any case.
//
// Mutation: giving only the outbound's streamSettings a sockopt, or matching the key with case.
func TestTheDownloadHalfOfXHTTPAsksTheBuiltInResolver(t *testing.T) {
	for _, key := range []string{"downloadSettings", "DownloadSettings", "DOWNLOADSETTINGS"} {
		for _, inExtra := range []bool{false, true} {
			for _, sockopt := range []string{"", `,"sockopt":{"domainStrategy":"AsIs"}`, `,"SockOpt":{}`, `,"Sockopt":null`} {
				ds := `"` + key + `":{"address":"dl.example.com","port":443,"method":"xhttp"` + sockopt + `}`
				inner, path := ds, "outbounds[0].streamSettings.xhttpSettings."+key
				if inExtra {
					inner = `"extra":{` + ds + `}`
					path = "outbounds[0].streamSettings.xhttpSettings.extra." + key
				}
				frag := `{"outbounds":[{"protocol":"vless","settings":{"address":"a.example.com","port":443,` +
					`"id":"5783a3e7-e373-51cd-8642-c83782b807c5","encryption":"none"},"streamSettings":{"method":"xhttp",` +
					`"security":"tls","xhttpSettings":{` + inner + `}}}]}`
				res := tableCheck(t, frag, path)
				name := key + sockopt
				for where, o := range renderedOutbounds(t, res) {
					ss, _ := o["streamSettings"].(map[string]any)
					forcesIPv4(t, name+", the upload half in "+where, ss)
					x, _ := ss["xhttpSettings"].(map[string]any)
					if inExtra {
						x, _ = x["extra"].(map[string]any)
					}
					dl, ok := x[key].(map[string]any)
					if !ok {
						t.Fatalf("%s, %s: the rendered outbound lost its %s", name, where, key)
					}
					// A sockopt spelled another way keeps its spelling, so it is looked for by fold.
					n := 0
					for k, v := range dl {
						if !strings.EqualFold(k, "sockopt") {
							continue
						}
						n++
						if so, _ := v.(map[string]any); so["domainStrategy"] != "ForceIPv4" {
							t.Errorf("%s, the download half in %s (extra %v): %s is %v", name, where, inExtra, k, v)
						}
					}
					if n != 1 {
						t.Errorf("%s, the download half in %s (extra %v): %d sockopt keys, want 1", name, where, inExtra, n)
					}
				}
			}
		}
	}
}

// tableCheck is the normal form of a fragment whose one unknown key an admin accepted, as the
// node's own door makes it.
func tableCheck(t *testing.T, frag, accepted string) []byte {
	t.Helper()
	res := xrayschema.Newest().Check([]byte(frag), []string{accepted})
	if !res.OK() {
		t.Fatalf("fragment refused: %+v %+v", res.Rejected, res.Warnings)
	}
	return res.Normalized
}
