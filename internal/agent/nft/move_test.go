package nft

import (
	"net/netip"
	"strings"
	"testing"
)

// 9.1: while a bind address moves, the table holds the rules of both addresses, so the
// listener that still serves and the one that is opening both stay out of the
// connection-tracking table. With no move the text is the one of before.
func TestBindChangeRendersBothAddresses(t *testing.T) {
	p := proxyParams()
	p.DNSIPOld = netip.MustParseAddr("203.0.114.8")
	p.Proxy.ProxyIPOld = netip.MustParseAddr("203.0.115.6")
	s, err := Render(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ip daddr 203.0.114.9 udp dport 53 notrack", "ip daddr 203.0.114.8 udp dport 53 notrack",
		"ip daddr 203.0.114.8 tcp dport 53 notrack",
		"ip saddr 203.0.114.9 udp sport 53 notrack", "ip saddr 203.0.114.8 udp sport 53 notrack",
		"ip saddr 203.0.114.8 tcp sport 53 notrack",
		"ip daddr 203.0.115.7 tcp dport { 80, 443 } notrack", "ip daddr 203.0.115.6 tcp dport { 80, 443 } notrack",
		"ip saddr 203.0.115.6 tcp sport { 80, 443 } notrack",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
	// Xray may reach neither of the old addresses, as it may not reach the new ones.
	if !strings.Contains(s, "203.0.114.8") || !strings.Contains(s, "203.0.115.6/") && !strings.Contains(s, "203.0.115.6,") && !strings.Contains(s, "203.0.115.6 }") {
		t.Errorf("the deny list does not hold the old addresses")
	}

	plain, err := Render(proxyParams())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain, "203.0.114.8") || strings.Contains(plain, "203.0.115.6") {
		t.Error("an old address in a table with no move")
	}
	// An old address equal to the new one adds nothing.
	same := proxyParams()
	same.DNSIPOld, same.Proxy.ProxyIPOld = same.DNSIP, same.Proxy.ProxyIP
	got, err := Render(same)
	if err != nil {
		t.Fatal(err)
	}
	if got != plain {
		t.Error("an old address equal to the new one changed the text")
	}
}

func TestBindChangeOldAddressIsChecked(t *testing.T) {
	for name, mod := range map[string]func(*Params){
		"old dns unspecified":    func(p *Params) { p.DNSIPOld = netip.IPv4Unspecified() },
		"old proxy multicast":    func(p *Params) { p.Proxy.ProxyIPOld = netip.MustParseAddr("224.0.0.1") },
		"old proxy is the dns":   func(p *Params) { p.Proxy.ProxyIPOld = p.DNSIP },
		"old dns family differs": func(p *Params) { p.DNSIPOld = netip.MustParseAddr("2001:db8::9") },
	} {
		p := proxyParams()
		mod(&p)
		_, err := Render(p)
		if name == "old dns family differs" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
