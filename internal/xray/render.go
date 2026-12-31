package xray

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/nets"
)

// Ports and addresses of a slot (7.4).
const (
	slotAAddr  = "127.0.0.20"
	slotBAddr  = "127.0.0.21"
	DirectPort = 20000
	// FirstPort and LastPort are the SOCKS inbounds of the configs: one port each, and
	// one more while an older generation drains.
	FirstPort = 20001
	LastPort  = 20255
)

// socksRcvBuf is SO_RCVBUF of Xray's end of each SOCKS leg, which the kernel doubles into
// the receive buffer and, once it is set, no longer grows. While an upload stands against a
// closed window Xray does not read its leg, and the leg keeps what waits in it in the slot's
// memory after ctrlz-proxy has reset it, until Xray closes it. Left to the kernel it grows to
// tcp_rmem's 2 MiB on loopback (p4b-proxy 5.5). It is the size ctrlz-proxy sets on its end.
const socksRcvBuf = 128 << 10

// directRcvBuf is SO_RCVBUF of the socket that `direct` dials to a site, which the kernel doubles
// into a receive buffer that it no longer grows. A site can be a tenant's own server: it leaves
// out one byte and sends the rest behind the hole, which Xray cannot read, so the socket keeps it
// in the slot's memory, ctrlz-proxy holds nothing that its trim could see, and left to the kernel
// that is tcp_rmem's 2 MiB a socket. One account's ninth of the pool of `direct`, 2,222
// connections, then holds at most 1.1 GiB, under the slots' value of 1.5 GiB, where 512 KiB here
// would be 2.2 GiB. The price is the speed of one download from a site, whose window the kernel
// makes a quarter to a half of the buffer: 128 to 256 KiB, so 50 to 100 Mbit/s at 20 ms and 20
// to 40 at 50 ms (p4b-proxy 5.4). An exit's socket stays the kernel's: its peer is the owner's
// server, over a long path.
const directRcvBuf = 256 << 10

// SlotAddr is the loopback address of a slot's inbounds.
func SlotAddr(slot string) string {
	if slot == "b" {
		return slotBAddr
	}
	return slotAAddr
}

func otherSlot(s string) string {
	if s == "a" {
		return "b"
	}
	return "a"
}

// Tags (7.4): id as 32 hex digits, g the generation, n the outbound of the chain.
func inTag(id string, g int) string       { return fmt.Sprintf("in:%s.%d", id, g) }
func ruleTag(id string, g int) string     { return fmt.Sprintf("L%s.%d", id, g) }
func outTag(id string, g, n int) string   { return fmt.Sprintf("L%s.%d.%d", id, g, n) }
func idHex(id []byte) string              { return hex.EncodeToString(id) }
func socksAddr(slot string, p int) string { return fmt.Sprintf("%s:%d", SlotAddr(slot), p) }

// runRec is one config as a slot runs it: the generation, the port of its inbound
// and the normalised fragment that xrayschema returned (never the text the panel
// stored: no byte of that reaches Xray, 7.2).
type runRec struct {
	ID       string `json:"id"`
	Gen      int    `json:"gen"`
	Port     int    `json:"port"`
	Outs     int    `json:"outs"` // number of outbounds of the chain, to remove them
	Hash     string `json:"hash"` // sha256 of the fragment the hub sent, hex
	Frag     []byte `json:"frag"` // normalised {"outbounds":[...]}
	Location uint32 `json:"loc"`
	Priority uint32 `json:"prio"`
	Stateful bool   `json:"stateful,omitempty"`
	// Accepted is the list of unknown keys the admin accepted for this very fragment: the
	// fragment is checked again against the allow list when it is carried into a new process
	// or the agent starts, and must pass with what was accepted for it, not for a later edit.
	Accepted []string `json:"acc,omitempty"`
}

// baseInput is what the base configuration of a slot depends on.
type baseInput struct {
	Slot    string
	APISock string
	// Unbound is the identified Unbound, ip:port. The dns section sends every lookup
	// of Xray there and nowhere else.
	Unbound string
	// Blocked are the ranges that `direct` refuses: every non-public range and every
	// node and panel address (7.4).
	Blocked []netip.Prefix
}

// allIPv6 is the whole IPv6 space. Xray on a node has no IPv6 egress (7.4): every dial is
// IPv4-only by construction, and the one IPv6 dial left, an exit whose server address is
// an IPv6 literal, is refused here and by nftables (the first rule of xray_out). Blocking
// the whole family needs no list of IPv6 node or panel addresses, which the node is never
// sent, so it cannot miss one. nftables is the authority; this is the second layer.
var allIPv6 = netip.MustParsePrefix("::/0")

// blockedRanges is the list of finalRules: the IPv4 non-public ranges that Unbound and
// nftables use too (package nets), with the IPv4 addresses of the nodes of the table,
// and all of IPv6. nets.Merge drops every IPv6 prefix that ::/0 covers, which is every
// one, so the list is the IPv4 prefixes plus ::/0, and an IPv6 node address that
// changes does not change the list (and so does not rebuild the idle slot).
func blockedRanges(addrs []netip.Addr) []netip.Prefix {
	extra := [][]netip.Prefix{nets.NonPublic(), {allIPv6}}
	for _, a := range addrs {
		extra = append(extra, nets.ForAddr(a))
	}
	return nets.Merge(extra...)
}

// slotConfig renders the whole configuration of a slot: the base of 7.4 and every
// running config. It is what the slot starts from, so a restart of Xray comes up
// with the running set, and what `run -test` is given.
func slotConfig(b baseInput, running []runRec) ([]byte, error) {
	// Xray sets the option on the socket before it connects it, so the window scale of the SYN
	// already follows the fixed buffer.
	direct := map[string]any{
		"tag": "direct", "protocol": "freedom",
		"settings": map[string]any{"finalRules": finalRules(b.Blocked)},
		"streamSettings": map[string]any{"sockopt": map[string]any{
			"domainStrategy": "ForceIPv4", "customSockopt": []any{fixedRcvBuf(directRcvBuf)},
		}},
	}
	outbounds := []any{map[string]any{"tag": "blocked", "protocol": "blackhole"}, direct}
	inbounds := []any{socksInbound("direct", b.Slot, DirectPort)}
	rules := []any{map[string]any{"type": "field", "inboundTag": []string{"direct"}, "outboundTag": "direct"}}

	sorted := append([]runRec(nil), running...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	for _, r := range sorted {
		p, err := renderConfig(b, r)
		if err != nil {
			return nil, err
		}
		outbounds = append(outbounds, p.outbounds...)
		inbounds = append(inbounds, p.inbound)
		rules = append(rules, p.rule)
	}
	cfg := map[string]any{
		"log":    map[string]any{"access": "none", "loglevel": "none"},
		"policy": map[string]any{"levels": map[string]any{"0": policyLevel()}},
		"api": map[string]any{
			"tag": "api", "listen": b.APISock + ",0600",
			"services": []string{"HandlerService", "RoutingService"},
		},
		// tcp+local goes straight to that server; tcp:// would go through routing, whose
		// first outbound is the blackhole (B0 E08).
		"dns":       map[string]any{"servers": []string{"tcp+local://" + b.Unbound}, "queryStrategy": "UseIPv4"},
		"outbounds": outbounds,
		"inbounds":  inbounds,
		"routing":   map[string]any{"domainStrategy": "AsIs", "rules": rules},
	}
	return json.Marshal(cfg)
}

// policyLevel is the one policy of every connection of a slot (7.4, D31). It is part of the
// signature of the base (baseSignature), so a slot that runs with other values is rebuilt.
//
// uplinkOnly is what Xray waits, once the other side has ended, before it closes the SOCKS leg:
// no outbound passes a half close on to the leg, so this wait is how late a client sees the end of
// a page that has no length, and ctrlz-proxy resets a half closed client that is silent longer
// than its Options.ClientGone, which has to stay well above this (p4b-proxy 5.5). It is not 0,
// which ends a chain at once with what may still lie in the pipe of a dialerProxy hop. It restarts
// with every read from the leg and not while a write to the exit waits, so an upload goes on after
// the site has ended its side only while no write to the exit stalls for about this long: one that
// does loses its leg, with what Xray had not read (accepted, p4b-proxy 5.5).
//
// downlinkOnly stays 10: where Xray splices, the bytes of a download do not count as activity
// (p4b-proxy 5.5, "Not taken").
func policyLevel() map[string]any {
	return map[string]any{"handshake": 4, "connIdle": 600, "uplinkOnly": 1, "downlinkOnly": 10, "bufferSize": 16}
}

// fixedRcvBuf is the customSockopt that sets SO_RCVBUF. The numbers are Linux's SOL_SOCKET (1)
// and SO_RCVBUF (8); Xray's own default level is TCP.
func fixedRcvBuf(bytes int) map[string]any {
	return map[string]any{"system": "linux", "level": "1", "opt": "8", "value": strconv.Itoa(bytes), "type": "int"}
}

func socksInbound(tag, slot string, port int) map[string]any {
	// Xray sets it on the listening socket, from which every accepted one inherits it.
	rcvbuf := fixedRcvBuf(socksRcvBuf)
	return map[string]any{
		"tag": tag, "listen": SlotAddr(slot), "port": port, "protocol": "socks",
		"settings":       map[string]any{"auth": "noauth", "udp": false},
		"sniffing":       map[string]any{"enabled": false},
		"streamSettings": map[string]any{"sockopt": map[string]any{"customSockopt": []any{rcvbuf}}},
	}
}

// pieces are the three things one config adds to a slot, in the order the API
// takes them (7.5 step 2: ado, adrules -append, adi).
type pieces struct {
	outbounds []any
	rule      any
	inbound   any
}

// renderConfig turns a normalised fragment into the outbounds, rule and inbound of
// generation r.Gen. The tag n of the normal form is the position in the chain
// (0 to 7), so `L<id>.<g>.<n>` and each dialerProxy are rewritten to it.
func renderConfig(b baseInput, r runRec) (pieces, error) {
	dec := json.NewDecoder(bytes.NewReader(r.Frag))
	dec.UseNumber()
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := dec.Decode(&doc); err != nil || len(doc.Outbounds) == 0 || len(doc.Outbounds) > 8 {
		return pieces{}, errors.New("xray: a stored fragment does not parse")
	}
	for i, o := range doc.Outbounds {
		o["tag"] = outTag(r.ID, r.Gen, i)
		if err := forceStrategy(o, r.ID, r.Gen); err != nil {
			return pieces{}, err
		}
		setFinalRules(o, b.Blocked)
		ipv4Tunnel(o)
	}
	in := inTag(r.ID, r.Gen)
	outs := make([]any, len(doc.Outbounds))
	for i, o := range doc.Outbounds {
		outs[i] = o
	}
	return pieces{
		outbounds: outs,
		inbound:   socksInbound(in, b.Slot, r.Port),
		rule: map[string]any{
			"type": "field", "ruleTag": ruleTag(r.ID, r.Gen),
			"inboundTag": []string{in}, "outboundTag": outTag(r.ID, r.Gen, 0),
		},
	}, nil
}

// finalRules is the allow list of a freedom outbound: it judges the address that
// was dialled, after the name was resolved (7.4).
//
// The delay of the block rule is how many seconds Xray keeps a refused connection
// open, reading and discarding, before it closes it. Left out it is a random 30 to
// 90 s, which hides a server's rules from strangers who probe it. Our inbounds are
// loopback only, and the SOCKS reply has already said success by then: the proxy
// sees only silence, which on port 80 it never gives up on (5.2 step 6), so it would
// hold the client's connection for all that time. 0 closes at once. A release that
// does not know the key ignores it, since Xray's loader refuses no unknown key.
func finalRules(blocked []netip.Prefix) []any {
	cidrs := make([]string, 0, len(blocked))
	seen := make(map[string]bool, len(blocked))
	for _, p := range blocked {
		s := xrayCIDR(p)
		if !seen[s] {
			seen[s] = true
			cidrs = append(cidrs, s)
		}
	}
	return []any{
		map[string]any{"action": "block", "ip": cidrs, "delay": 0},
		map[string]any{"action": "allow", "network": []string{"tcp"}},
	}
}

// xrayCIDR spells a prefix the way Xray's rule parser accepts it. The parser reads the address first,
// reduces an IPv4-mapped IPv6 address (::ffff:a.b.c.d) to IPv4 and then compares the prefix length with 32:
// the pinned release refuses the whole config with "CIDR prefix length 104 exceeds max 32" for
// ::ffff:0.0.0.0/104 (found by the xray lab). The mapped form is the same set as the IPv4 prefix, which the
// list holds already, so it is written as that prefix.
func xrayCIDR(p netip.Prefix) string {
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(a.Unmap(), p.Bits()-96).String()
	}
	return p.String()
}

// setFinalRules gives a freedom outbound of a fragment the rules of `direct`: a hop
// that ends a dialerProxy chain resolves its server's name itself, and xrayschema
// refuses finalRules in a fragment because the node writes them (7.4). A fragment
// that carried its own settings keeps them; only finalRules is set.
func setFinalRules(o map[string]any, blocked []netip.Prefix) {
	if p, _ := o["protocol"].(string); p != "freedom" {
		return
	}
	st, _ := o["settings"].(map[string]any)
	if st == nil {
		st = map[string]any{}
		o["settings"] = st
	}
	st["finalRules"] = finalRules(blocked)
}

// defaultTunnelAddr is the IPv4 half of what the release gives a wireguard outbound that has no
// "address" (infra/conf/wireguard.go). The other half is an IPv6 address.
const defaultTunnelAddr = "10.0.0.1"

// ipv4Tunnel keeps a wireguard outbound to IPv4 inside its tunnel (7.4: destinations are resolved
// as IPv4 only). Neither domainStrategy nor the dns section reaches there: the outbound resolves a
// destination itself, and with an IPv6 entry in "address" it asks AAAA too and dials those answers
// first, each with its share of the handshake time but at least 2 s (proxy/wireguard/netstack.go).
// A peer that carries no IPv6 then costs 2 s at a site with one AAAA, and the whole connection at a
// site with two, while a probe of a site with none or one stays healthy. A list with no IPv4 entry
// is left as pasted: nothing would remain of it. An entry that is no address is left too, so that
// Xray still refuses it. A missing list is written, because the release's default has IPv6 in it.
func ipv4Tunnel(o map[string]any) {
	if p, _ := o["protocol"].(string); p != "wireguard" {
		return
	}
	st, _ := o["settings"].(map[string]any)
	if st == nil {
		return // no peers either: Xray refuses the outbound
	}
	key := ""
	for k, v := range st {
		if strings.EqualFold(k, "address") && v != nil {
			key = k
		}
	}
	if key == "" {
		dropFold(st, "address")
		st["address"] = []any{defaultTunnelAddr}
		return
	}
	list, _ := st[key].([]any)
	kept := make([]any, 0, len(list))
	has4 := false
	for _, e := range list {
		s, _ := e.(string)
		a, err := netip.ParseAddr(s)
		if err != nil {
			var p netip.Prefix
			if p, err = netip.ParsePrefix(s); err == nil {
				a = p.Addr()
			}
		}
		switch {
		case err != nil:
			kept = append(kept, e)
		case a.Is4(): // the test of netstack.go: an IPv4-mapped address counts as IPv6 there
			has4 = true
			kept = append(kept, e)
		}
	}
	if has4 {
		st[key] = kept
	}
}

// forceStrategy sends every name an outbound may dial to the built-in DNS client
// (7.4): it sets domainStrategy ForceIPv4 on every sockopt at any depth, gives one
// to every stream configuration that has none, and rewrites dialerProxy to the tag
// of the chain position. Only a Force strategy returns the error of a failed
// lookup; with UseIP, or with no sockopt at all, the dial asks the host resolver
// (B0 E08), which the guard of 5.5 cuts and which would show the exit's name on
// the path.
//
// A stream configuration stands in two places: streamSettings, of every protocol,
// wireguard included (it opens its socket with DialSystem and their sockopt), and
// xhttp's downloadSettings, which is dialled with a sockopt of its own.
func forceStrategy(o map[string]any, id string, g int) error {
	var walk func(v any, depth int) error
	walk = func(v any, depth int) error {
		if depth > 40 {
			return errors.New("xray: a stored fragment is too deep")
		}
		switch t := v.(type) {
		case map[string]any:
			for k, c := range t {
				// Xray matches keys without regard to case, and a subtree the admin accepted as unknown
				// is stored as pasted, so "SockOpt" is a sockopt too (7.4: every one, whatever the
				// fragment says).
				if strings.EqualFold(k, "sockopt") {
					if so, ok := c.(map[string]any); ok {
						dropFold(so, "domainStrategy")
						so["domainStrategy"] = "ForceIPv4"
						if err := rewriteDialer(so, id, g); err != nil {
							return err
						}
					}
				}
				// The download half of xhttp takes the outer sockopt only with "penetrate"
				// (XCB-2). Any key that folds to the name, wherever the paste put it: the
				// loader reads it without case, in xhttpSettings and in its extra.
				if strings.EqualFold(k, "downloadSettings") {
					if ds, ok := c.(map[string]any); ok {
						addSockopt(ds)
					}
				}
				if err := walk(c, depth+1); err != nil {
					return err
				}
			}
		case []any:
			for _, c := range t {
				if err := walk(c, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(o, 0); err != nil {
		return err
	}
	ss, _ := o["streamSettings"].(map[string]any)
	if ss == nil {
		ss = map[string]any{}
		o["streamSettings"] = ss
	}
	addSockopt(ss)
	return nil
}

// addSockopt gives a stream configuration that has no sockopt object one that
// forces IPv4. A sockopt that is there is left to the walk of forceStrategy
// (strategy and dialerProxy).
func addSockopt(stream map[string]any) {
	for k, v := range stream {
		if _, isMap := v.(map[string]any); isMap && strings.EqualFold(k, "sockopt") {
			return
		}
	}
	// A null under another spelling could be read after ours and take it away again.
	dropFold(stream, "sockopt")
	stream["sockopt"] = map[string]any{"domainStrategy": "ForceIPv4"}
}

// dropFold deletes every key of m that is name in any case.
func dropFold(m map[string]any, name string) {
	for k := range m {
		if strings.EqualFold(k, name) {
			delete(m, k)
		}
	}
}

func rewriteDialer(so map[string]any, id string, g int) error {
	// One spelling only: a "DialerProxy" beside a "dialerProxy" would let the loader pick the
	// one this function did not rewrite.
	var d any
	var ok bool
	for k, v := range so {
		if strings.EqualFold(k, "dialerProxy") {
			if ok {
				return errors.New("xray: a dialerProxy is given twice")
			}
			d, ok = v, true
			delete(so, k)
		}
	}
	if !ok {
		return nil
	}
	s, _ := d.(string)
	if s == "" {
		delete(so, "dialerProxy")
		return nil
	}
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil || n < 0 || n > 7 || fmt.Sprint(n) != s {
		return errors.New("xray: a dialerProxy is not a chain position")
	}
	so["dialerProxy"] = outTag(id, g, n)
	return nil
}

// addCalls are the three stdin texts of a live add: ado, adrules, adi.
func addCalls(b baseInput, r runRec) (ado, adrules, adi []byte, err error) {
	p, err := renderConfig(b, r)
	if err != nil {
		return nil, nil, nil, err
	}
	ado, _ = json.Marshal(map[string]any{"outbounds": p.outbounds})
	adrules, _ = json.Marshal(map[string]any{"routing": map[string]any{"rules": []any{p.rule}}})
	adi, _ = json.Marshal(map[string]any{"inbounds": []any{p.inbound}})
	return ado, adrules, adi, nil
}

// removeTags are the tags of one generation of a config, for rmrules, rmi and rmo.
func removeTags(r runRec) (rule, in string, outs []string) {
	for n := 0; n < r.Outs; n++ {
		outs = append(outs, outTag(r.ID, r.Gen, n))
	}
	return ruleTag(r.ID, r.Gen), inTag(r.ID, r.Gen), outs
}

// stringsOf reads every string of a JSON text, for the redaction of error texts.
func stringsOf(raw []byte) []string {
	var out []string
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil
	}
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case string:
			out = append(out, t)
		case map[string]any:
			for _, c := range t {
				walk(c)
			}
		case []any:
			for _, c := range t {
				walk(c)
			}
		}
	}
	walk(v)
	return out
}

// redact replaces every string value of the fragment that the error text repeats
// with <value> and clips the result (7.5 step 1: the text may hold a password or an
// address that an admin pasted), longest values first so a short value inside a
// long one does not leave the rest of it.
func redact(text string, fragment []byte) string {
	var vals []string
	seen := map[string]bool{}
	add := func(v string) {
		if len(v) >= 3 && v != "<value>" && strings.TrimSpace(v) != "" && !seen[v] {
			seen[v] = true
			vals = append(vals, v)
		}
	}
	for _, v := range stringsOf(fragment) {
		// xrayctl turns a control character into a space before the text gets here, and
		// Xray prints some values in Go's quoted form, so the value is also looked for
		// in those two spellings (a tab or a quote inside a password is no reason for it
		// to reach the panel).
		q := strconv.Quote(v)
		q = q[1 : len(q)-1]
		for _, s := range []string{v, q} {
			add(s)
			add(mapControl(s))
		}
	}
	sort.Slice(vals, func(i, j int) bool { return len(vals[i]) > len(vals[j]) })
	for _, v := range vals {
		text = strings.ReplaceAll(text, v, "<value>")
	}
	text = mapControl(strings.ToValidUTF8(text, "?"))
	if len(text) > 500 {
		text = strings.ToValidUTF8(text[:500], "")
	}
	return text
}

// mapControl is what xrayctl does to the child's text: a control character is a space.
func mapControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}
