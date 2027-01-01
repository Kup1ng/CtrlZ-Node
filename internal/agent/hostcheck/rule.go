package hostcheck

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
)

// Judging one rule: what it does to packets, and whether any of them can be the node's.

// harmlessTargets are the xt targets that neither stop a packet nor send it elsewhere. Every
// other one (REJECT, DNAT, REDIRECT, TPROXY, NFQUEUE, one this list has never heard of) is
// judged as filtering, since its effect cannot be read from the output of nft.
var harmlessTargets = map[string]bool{
	// They write down, count or mark.
	"LOG": true, "NFLOG": true, "TRACE": true, "AUDIT": true, "MARK": true, "CONNMARK": true,
	"CT": true, "NOTRACK": true, "CLASSIFY": true, "SECMARK": true, "CONNSECMARK": true, "HMARK": true,
	"SET": true, "RATEEST": true, "IDLETIMER": true, "LED": true,
	// They rewrite a header and let the packet go on.
	"TCPMSS": true, "TCPOPTSTRIP": true, "DSCP": true, "TOS": true, "TTL": true, "HL": true, "ECN": true,
	"CHECKSUM": true, "MASQUERADE": true, "SNAT": true,
}

// limitingMatches are the xt matches that let only a part of the packets through.
var limitingMatches = map[string]bool{
	"limit": true, "hashlimit": true, "connlimit": true, "recent": true, "quota": true, "statistic": true,
}

// rule says what one rule does to the node's traffic ("" for nothing the product minds), and
// the chains that traffic can be sent on to. A rule that one of its matches scopes away has
// neither: its matches are ANDed, so one that no packet of the node passes is enough.
func (s scope) rule(exprs []json.RawMessage) (what string, targets []string) {
	away, verdict := false, false
	var limited string
	if len(s.resolvers) > 0 && !sparesDNS(exprs) {
		s.used = slices.Clip(s.used)
		for _, ip := range s.resolvers {
			s.used = append(s.used, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	found := func(w string) {
		if what == "" {
			what = w
		}
	}
	for _, e := range exprs {
		var m map[string]json.RawMessage
		if json.Unmarshal(e, &m) != nil {
			// An nft with no JSON form for a statement prints its text as a string.
			var text string
			if json.Unmarshal(e, &text) == nil && strings.HasPrefix(text, "xt ") && !strings.HasPrefix(text, "xt match") {
				verdict = true
				found("xt statement")
			}
			continue
		}
		for name, v := range m {
			switch name {
			case "match":
				away = away || s.matchAway(v)
			case "drop", "reject", "queue":
				verdict = true
				found(name)
			case "accept", "return":
				verdict = true
			case "jump", "goto":
				verdict = true
				if t := jumpTarget(v); t != "" {
					targets = append(targets, t)
				}
			case "vmap":
				verdict = true
				w, ts := s.vmap(v)
				if w != "" {
					found(w)
				}
				targets = append(targets, ts...)
			case "limit", "quota":
				limited = name
			case "meter":
				found(name)
			case "set":
				// `meter` is a set statement holding a limit or a quota (the JSON has no word "meter").
				if hasStatement(v) {
					found("meter")
				}
			case "xt":
				var x struct {
					Type string `json:"type"`
					Name string `json:"name"`
				}
				// Some nft versions print {"xt":null}: then neither is known.
				_ = json.Unmarshal(v, &x)
				switch {
				case x.Type == "match":
					if limitingMatches[x.Name] {
						limited = "xt match " + x.Name
					}
				case harmlessTargets[x.Name]:
				default:
					verdict = true
					found(strings.TrimSpace("xt target " + short(x.Name)))
				}
			}
		}
	}
	if away {
		return "", nil
	}
	// A limit matters when a verdict hangs on it; one that only bounds a log line does not.
	if limited != "" && verdict {
		found(limited)
	}
	return what, targets
}

// vmap judges a verdict map entry by entry: an entry whose key cannot be the node's traffic
// does nothing to it, whatever its verdict. A named map cannot be read (-t has no elements).
func (s scope) vmap(v json.RawMessage) (what string, targets []string) {
	const unread = "verdict map that cannot be read"
	var m struct {
		Key  json.RawMessage `json:"key"`
		Data json.RawMessage `json:"data"`
	}
	var data struct {
		Set [][]json.RawMessage `json:"set"`
	}
	if json.Unmarshal(v, &m) != nil || json.Unmarshal(m.Data, &data) != nil || len(data.Set) == 0 {
		return unread, nil
	}
	for _, entry := range data.Set {
		if len(entry) != 2 {
			return unread, nil
		}
		if s.away(m.Key, entry[0]) {
			continue
		}
		var verdict map[string]json.RawMessage
		if json.Unmarshal(entry[1], &verdict) != nil || len(verdict) != 1 {
			return unread, nil
		}
		for name, arg := range verdict {
			switch name {
			case "accept", "return", "continue":
			case "jump", "goto":
				if t := jumpTarget(arg); t != "" {
					targets = append(targets, t)
				}
			default:
				what = "verdict map " + short(name)
			}
		}
	}
	return what, targets
}

func jumpTarget(v json.RawMessage) string {
	var t struct {
		Target string `json:"target"`
	}
	if json.Unmarshal(v, &t) != nil {
		return ""
	}
	return t.Target
}

// hasStatement says whether a set statement carries one of the limiting statements.
func hasStatement(v json.RawMessage) bool {
	var s struct {
		Stmt []map[string]json.RawMessage `json:"stmt"`
	}
	if json.Unmarshal(v, &s) != nil {
		return false
	}
	for _, st := range s.Stmt {
		for name := range st {
			switch name {
			case "limit", "quota", "drop", "reject", "queue":
				return true
			}
		}
	}
	return false
}
