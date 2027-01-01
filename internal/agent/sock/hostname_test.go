package sock

// The host rule (p4b-proxy 4.2, T404-SEC-4).

import (
	"io"
	"strings"
	"testing"
)

// Every name the rule takes is carried by a verdict target and by a serve frame through the real
// codec, and the names the proxy or a frame refuses are not taken. It fails when the rule takes
// more than the frames, or a numeric last label.
func TestHostNameTakesOnlyWhatTheFramesCarry(t *testing.T) {
	longest := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	id := make([]byte, 16)
	for _, c := range []struct {
		name string
		want bool
	}{
		{"www.example.com", true}, {"a_b-c.example.com", true}, {"name-.example.com", true}, {"9.example.com", true},
		{longest, true}, {longest + "d", false}, {"", false}, {"-name.example.com", false}, {"_name.example.com", false},
		{"example.com-", false}, {"example.com_", false}, {"host.example.123", false}, {"192.0.2.1", false},
		{"2001:db8::1", false}, {`a\032b.example.com`, false}, {`a\.b.example.com`, false}, {"Upper.example.com", false},
		{"example.com.", false},
	} {
		if got := HostName(c.name); got != c.want {
			t.Errorf("HostName(%q) = %v", c.name, got)
		}
		if !c.want {
			continue
		}
		serve := &ServeFrame{Name: c.name, Port: 443, Endpoint: id, Account: id, Source: []byte{127, 0, 0, 1}}
		if err := ServeCodec.Write(io.Discard, serve); err != nil {
			t.Errorf("serve frame of %q: %v", c.name, err)
		}
		v := &LinkVerdict{ID: 1, Kind: VerdictProxy, Targets: []Target{{Socks: "127.0.0.20:20000", Host: c.name, Port: 443}}}
		if err := LinkCodec.Write(io.Discard, &LinkMsg{Type: TLinkVerdict, Verdict: v}); err != nil {
			t.Errorf("verdict of %q: %v", c.name, err)
		}
	}
}
