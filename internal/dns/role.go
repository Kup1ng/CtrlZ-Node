package dns

import (
	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
)

// roleLabel is the first label of the role name, role.verify.<zone> (SC 5.2b, Role
// check). It is not a verify label (those are 26 base32 characters), so it can never
// collide with the probe of 8a.4 or with a label a client made up.
const roleLabel = "role"

// isRoleName reports whether qn is role.verify.<zone> for one of the live zones.
func (s *Settings) isRoleName(qn names.Name) bool {
	// Only a name that ends in "verify." plus a zone can match, and the first label is
	// short, so a query of any other length is turned away before its text is built.
	if len(s.roleNames) == 0 || qn.Labels() < 3 || len(qn.Label(0)) != len(roleLabel) {
		return false
	}
	q := NameText(qn)
	for _, r := range s.roleNames {
		if q == r {
			return true
		}
	}
	return false
}

// roleStep is the role check of SC 5.2b for a Plain query, before identity and before
// the free order. It answers in two cases and otherwise lets the query go on:
//
//   - the role name, whatever the hold. Over TCP the TXT carries one string, "dns <address>"
//     on the DNS_IP listener and "free <address>" on the FREE_IP one, TTL 0. Every other
//     type of that name is NODATA, as for any verify name. Nothing is recorded: the hub
//     asks every few seconds and the answer must leave no trace, and no free counter
//     moves. A listener that has no advertised address of its role answers REFUSED, which
//     the hub reads as no result, never as a mismatch. Over UDP, of every type, the
//     reply is empty with TC set: the hub asks over TCP only, so a UDP answer would serve
//     only a spoofed source (an unlogged reflector whose answer is larger than the query)
//     and a scanner; an honest resolver retries over TCP at once.
//   - while the hold is on, REFUSED for every other query.
//
// shape is the rcode of a message that is not one IN question, or -1; such a message is
// held too but never matches the role name.
func (h *Handler) roleStep(req *listen.Request, set *Settings, qn names.Name, shape int) (listen.Reply, bool) {
	q := req.Msg
	if shape < 0 && set.isRoleName(qn) {
		qs := q.Question[0]
		if req.Transport == listen.UDP {
			// listen.Truncated holds the header and the question only, and NoCookie keeps the
			// listener from adding a server cookie, so the reply is never larger than the
			// query and a spoofed source gains nothing.
			return listen.Reply{Msg: listen.Truncated(q), NoCookie: true}, true
		}
		zn, _ := set.zoneFor(qn)
		if qs.Qtype != dns.TypeTXT {
			return listen.Reply{Msg: nodataMsg(q, zn)}, true
		}
		role, addr := "dns", set.selfIP
		if req.Free {
			role, addr = "free", set.freeIP
		}
		if !addr.IsValid() {
			return listen.Reply{Msg: rcodeMsg(q, dns.RcodeRefused)}, true
		}
		m := authMsg(q)
		m.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: qs.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 0},
			Txt: []string{role + " " + addr.Unmap().String()}}}
		return listen.Reply{Msg: m}, true
	}
	if h.cfg.Held != nil && h.cfg.Held() {
		return listen.Reply{Msg: rcodeMsg(q, dns.RcodeRefused)}, true
	}
	return listen.Reply{}, false
}
