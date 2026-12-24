package dns

import (
	"testing"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
)

// The join of NX (the role name, TCP only) and B1 (the recorder): the hub asks for the role
// name every few seconds and the answer must leave no trace, so with a recorder on neither
// the TCP answer nor the empty TC reply over UDP may become an Event.
func TestRoleNameIsNeverRecorded(t *testing.T) {
	w, l := recWorld(t)
	for _, src := range []string{stranger, claimedSrc} {
		if got := txtOf(roleQuery(w, qopt{t: listen.TCP, src: src, validated: vptr(false)})); got != "dns "+selfDNSIP {
			t.Fatalf("TCP role answer of %s: %q", src, got)
		}
		q := new(dns.Msg)
		q.SetQuestion("role.verify."+testZone+".", dns.TypeTXT)
		if rep := w.callMsg(qopt{t: listen.UDP, src: src, validated: vptr(false)}, q); rep.Msg == nil || !rep.Msg.Truncated {
			t.Fatalf("UDP role reply of %s: %v", src, rep.Msg)
		}
	}
	noEvents(t, l, "the role name over TCP and UDP")
}
