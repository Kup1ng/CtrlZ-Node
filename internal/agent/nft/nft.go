// Package nft renders the agent's one nftables table and applies it through
// `nft -f` (p4-nodes 7.3, SC 5.2a Connection tracking, 8a.11 L13 clause 1,
// 7.10).
//
// What the table holds, and what it never holds:
//   - notrack for UDP and TCP to port 53 of DNS_IP and of FREE_IP (D82) and their replies, and for the
//     UDP queries the free Unbound sends from its outgoing port range and their
//     replies, so neither a spoofed flood to port 53 nor the fan-out of a free miss
//     adds an entry to the connection-tracking table;
//   - on FREE_IP, an input chain that accepts UDP and TCP port 53 and drops every other
//     packet addressed to it, so the address serves free Plain DNS and nothing else (SC
//     5.2b, p4-nodes 7.9a Host);
//   - NTP (UDP 123) and NTS-KE (TCP 4460) out only to the panel host (7.10);
//   - never a rate, a meter, a quota, a connection count, a set that grows with
//     traffic or a per-source match on packets to DNS_IP. L13 clause 1 says the
//     product installs no such rule, and a test of this package fails the text
//     of any rendering that holds one.
//
// The text is rendered here and handed to nft by an interface, so the tests read
// the exact rules and a Windows development machine needs no nftables.
package nft

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"text/template"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx"
)

// Table is the name of the agent's table. Nothing else in the node touches it.
const Table = "ctrlz_agent"

// Params are what the table depends on.
type Params struct {
	// DNSIP is DNS_IP, the address of the Plain DNS listeners.
	DNSIP netip.Addr
	// DNSIPOld is the DNS_IP that a bind change is leaving (p4b-proxy 9.1): while dns moves
	// to the new address both carry the notrack rules, so neither the old listener that
	// still serves nor the new one that is opening meets the connection table. Invalid
	// for none.
	DNSIPOld netip.Addr
	// FreeIP is free_bind_ip (D82), the address of the free Plain listeners; invalid for a
	// node with none. It may be of either family, whatever DNS_IP is.
	FreeIP netip.Addr
	// FreeOutgoing is agent.conf's free_outgoing_interface (T-561), invalid for none. The
	// free Unbound sends from it, and free_in drops every new packet to FREE_IP, so the
	// two must differ; a NodeConfig can set free_bind_ip later than agent.conf was read,
	// which is why the table checks it too (N-r1-3).
	FreeOutgoing netip.Addr
	// PanelAddrs are the addresses of the panel host: the only place NTP and NTS-KE
	// may go. The caller resolves the host (4.2 gives it as an address or a name).
	PanelAddrs []netip.Addr
	// FreePortLo and FreePortHi are the free Unbound's outgoing-port-permit range.
	FreePortLo, FreePortHi int
	// Proxy, when set, adds the chains of the proxy role (p4b-proxy 5.5). Nil renders
	// the table of P4 alone, which is what a node without a proxy address has.
	Proxy *ProxyParams
}

// Validate refuses what cannot be rendered.
func (p Params) Validate() error {
	if !p.DNSIP.IsValid() || p.DNSIP.IsUnspecified() || p.DNSIP.IsMulticast() {
		return errors.New("nft: no DNS_IP")
	}
	if p.FreeIP.IsValid() {
		if p.FreeIP.IsUnspecified() || p.FreeIP.IsMulticast() {
			return errors.New("nft: bad FREE_IP")
		}
		// Two roles on one address would make the drop rule below judge DNS_IP's own
		// packets, and the node tells the roles apart by address (SC 5.2b, Bind addresses).
		if p.FreeOutgoing.IsValid() && p.FreeOutgoing.Unmap() == p.FreeIP.Unmap() {
			return errors.New("nft: free_outgoing_interface is the FREE_IP address")
		}
		if p.FreeIP.Unmap() == p.DNSIP.Unmap() || p.Proxy != nil && p.FreeIP.Unmap() == p.Proxy.ProxyIP.Unmap() {
			return errors.New("nft: FREE_IP is another role's address")
		}
	}
	if p.DNSIPOld.IsValid() && (p.DNSIPOld.IsUnspecified() || p.DNSIPOld.IsMulticast()) {
		return errors.New("nft: bad old DNS_IP")
	}
	if len(p.PanelAddrs) == 0 {
		return errors.New("nft: no panel address for NTP and NTS-KE")
	}
	for _, a := range p.PanelAddrs {
		if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() {
			return errors.New("nft: bad panel address")
		}
	}
	if p.FreePortLo < 1024 || p.FreePortHi < p.FreePortLo || p.FreePortHi > 65535 {
		return errors.New("nft: bad free port range")
	}
	if p.Proxy != nil {
		return p.Proxy.validate(p.DNSIP)
	}
	return nil
}

type view struct {
	Fam            string // ip or ip6, for DNS_IP
	DNSIP          netip.Addr
	OFam           string     // ip or ip6, for the old DNS_IP
	OldDNSIP       netip.Addr // invalid when no bind change is under way
	FFam           string     // ip or ip6, for FREE_IP
	FreeIP         netip.Addr // invalid when the node has none
	Lo, Hi         int
	Panel4, Panel6 []netip.Addr
	Table          string
	P              *proxyView
}

// The table is deleted and recreated in one transaction (add, delete, define),
// so applying it twice, or over an older rendering, never leaves two copies and
// never leaves a moment with no table.
const tmpl = `add table inet {{.Table}}
delete table inet {{.Table}}
table inet {{.Table}} {
	# p4-nodes 7.11 (design review R22): IPv4 TCP that carries IP options (a header of
	# other than 5 words) is dropped on arrival from every interface, loopback included.
	# The rule names no interface because a packet a local process sends to 127.0.0.1
	# passes prerouting with iif lo. Nothing on a node sends IPv4 options. It holds no
	# rate, no source match and no state, so SC 8a.11 L13 clause 1 and N5 hold.
	chain ipopts {
		type filter hook prerouting priority -300; policy accept;
		ip protocol tcp ip hdrlength != 5 drop
	}
	chain raw_in {
		type filter hook prerouting priority raw; policy accept;
		{{.Fam}} daddr {{.DNSIP}} udp dport 53 notrack
		{{.Fam}} daddr {{.DNSIP}} tcp dport 53 notrack
{{- if .OldDNSIP.IsValid}}
		{{.OFam}} daddr {{.OldDNSIP}} udp dport 53 notrack
		{{.OFam}} daddr {{.OldDNSIP}} tcp dport 53 notrack
{{- end}}
{{- if .FreeIP.IsValid}}
		{{.FFam}} daddr {{.FreeIP}} udp dport 53 notrack
		{{.FFam}} daddr {{.FreeIP}} tcp dport 53 notrack
{{- end}}
		udp sport 53 udp dport {{.Lo}}-{{.Hi}} notrack
{{- if .P}}
{{template "proxyraw" .P}}
{{- end}}
	}
	chain raw_out {
		type filter hook output priority raw; policy accept;
		{{.Fam}} saddr {{.DNSIP}} udp sport 53 notrack
		{{.Fam}} saddr {{.DNSIP}} tcp sport 53 notrack
{{- if .OldDNSIP.IsValid}}
		{{.OFam}} saddr {{.OldDNSIP}} udp sport 53 notrack
		{{.OFam}} saddr {{.OldDNSIP}} tcp sport 53 notrack
{{- end}}
{{- if .FreeIP.IsValid}}
		{{.FFam}} saddr {{.FreeIP}} udp sport 53 notrack
		{{.FFam}} saddr {{.FreeIP}} tcp sport 53 notrack
{{- end}}
		udp sport {{.Lo}}-{{.Hi}} udp dport 53 notrack
{{- if .P}}
{{template "proxyraw" .P}}
{{- end}}
	}
{{- if .FreeIP.IsValid}}
	chain free_in {
		type filter hook input priority filter; policy accept;
		{{.FFam}} daddr {{.FreeIP}} udp dport 53 accept
		{{.FFam}} daddr {{.FreeIP}} tcp dport 53 accept
		# Replies to connections the host itself opened (the hub stream, NTS-KE, probes,
		# apt) come back to FREE_IP when it is the host's source address (N-r1-7).
		{{.FFam}} daddr {{.FreeIP}} ct state established,related accept
		# The free Unbound's own UDP queries and their replies are notrack (raw_in and raw_out
		# above), so their state is untracked and the rule above never matches them: without
		# this line a node whose source address is FREE_IP drops every upstream reply and
		# every free cache miss times out (N-r2-1, N-r2-7).
		{{.FFam}} daddr {{.FreeIP}} udp sport 53 udp dport {{.Lo}}-{{.Hi}} accept
		# Neighbour discovery and path-MTU signals are what FREE_IP needs to be reachable
		# and to carry a large TCP answer (N-r1-8).
{{- if eq .FFam "ip6"}}
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, packet-too-big } ip6 daddr {{.FreeIP}} accept
{{- else}}
		icmp type destination-unreachable ip daddr {{.FreeIP}} accept
{{- end}}
		{{.FFam}} daddr {{.FreeIP}} drop
	}
{{- end}}
	chain time_out {
		type filter hook output priority filter; policy accept;
{{- if .Panel4}}
		udp dport 123 ip daddr != { {{range $i, $a := .Panel4}}{{if $i}}, {{end}}{{$a}}{{end}} } drop
		tcp dport 4460 ip daddr != { {{range $i, $a := .Panel4}}{{if $i}}, {{end}}{{$a}}{{end}} } drop
{{- else}}
		udp dport 123 meta nfproto ipv4 drop
		tcp dport 4460 meta nfproto ipv4 drop
{{- end}}
{{- if .Panel6}}
		udp dport 123 ip6 daddr != { {{range $i, $a := .Panel6}}{{if $i}}, {{end}}{{$a}}{{end}} } drop
		tcp dport 4460 ip6 daddr != { {{range $i, $a := .Panel6}}{{if $i}}, {{end}}{{$a}}{{end}} } drop
{{- else}}
		udp dport 123 meta nfproto ipv6 drop
		tcp dport 4460 meta nfproto ipv6 drop
{{- end}}
	}
{{- if .P}}
{{template "proxychains" .P}}
{{- end}}
}
`

var parsed = template.Must(template.Must(template.New("nft").Parse(tmpl)).Parse(proxyTmpl))

// Render returns the script for nft -f.
func Render(p Params) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	v := view{Fam: "ip", DNSIP: p.DNSIP.Unmap(), Lo: p.FreePortLo, Hi: p.FreePortHi, Table: Table}
	if v.DNSIP.Is6() {
		v.Fam = "ip6"
	}
	if p.DNSIPOld.IsValid() && p.DNSIPOld.Unmap() != p.DNSIP.Unmap() {
		v.OldDNSIP, v.OFam = p.DNSIPOld.Unmap(), "ip"
		if v.OldDNSIP.Is6() {
			v.OFam = "ip6"
		}
	}
	if p.FreeIP.IsValid() {
		v.FreeIP, v.FFam = p.FreeIP.Unmap(), "ip"
		if v.FreeIP.Is6() {
			v.FFam = "ip6"
		}
	}
	for _, a := range p.PanelAddrs {
		a = a.Unmap()
		if a.Is4() {
			v.Panel4 = append(v.Panel4, a)
		} else {
			v.Panel6 = append(v.Panel6, a)
		}
	}
	if p.Proxy != nil {
		v.P = p.Proxy.view(p)
	}
	var b bytes.Buffer
	if err := parsed.Execute(&b, v); err != nil {
		return "", fmt.Errorf("nft: render: %w", err)
	}
	return b.String(), nil
}

// applyTimeout bounds each nft run of Apply. Guard.apply holds the guard's lock over
// both, and the Xray manager's next step takes that lock: a stuck nft must fail the
// apply and release it, or the manager would stand still with no bound (INT2-r1-3).
var applyTimeout = 10 * time.Second

// Apply renders the table, has nft check it (-c) and then applies it. A script
// nft refuses changes nothing.
func Apply(ctx context.Context, r sysx.Runner, p Params) error {
	s, err := Render(p)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, applyTimeout)
	_, err = r.Run(cctx, []byte(s), "nft", "-c", "-f", "-")
	cancel()
	if err != nil {
		return fmt.Errorf("nft: check: %w", err)
	}
	actx, acancel := context.WithTimeout(ctx, applyTimeout)
	defer acancel()
	if _, err := r.Run(actx, []byte(s), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("nft: apply: %w", err)
	}
	return nil
}
