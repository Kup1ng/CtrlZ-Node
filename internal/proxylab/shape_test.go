package proxylab

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
)

// The shape of the attack case onetenant. It is outside the lab's build tag so that the ordinary
// job can put it to the product's own caps.
const (
	oneCount     = 20   // Endpoints of the one account
	oneSources   = 60   // attacking sources, three to each of the Endpoints
	onePerSource = 1000 // names each source asks
	oneEach      = 150  // connections each source tries to open
	// The share of one account of the Grant pool: an account gets one more only while it holds
	// less than an eighth of the free room (5.4), so alone it ends at a ninth.
	ninthHolders = 500_000 / 9
)

// The case judges that one account ends at a ninth of the Grant pool. The table has smaller caps,
// for an Endpoint and for one source of it, and a case shaped so that those stop it first reports
// a fault of the node that is not there. The lab itself needs a root and a node to say so.
//
// Mutations it catches: the case back at 2 sources an Endpoint with 1500 names (the Endpoint's caps
// hold the account at 40,960 Grants); a cap of an Endpoint lowered under what the case asks; the
// share rule of the holder pool removed (the account gets every name it asks).
func TestOneTenantCanReachItsShare(t *testing.T) {
	table := grant.NewTable(grant.DefaultLimits(), nil)
	account := [16]byte{0xac}
	held, refused := 0, map[string]int{}
	// Source after source at each step, as the lab's sources ask side by side.
	for j := range onePerSource {
		for i := range oneSources {
			ep := [16]byte{0xe0, byte(i % oneCount)}
			// No claim and no authorized prefix, as for the lab's clients.
			r := table.Put(&grant.PutReq{Name: fmt.Appendf(nil, "m%d-%d", i, j), Source: netip.AddrFrom4([4]byte{11, 91, 100, byte(1 + i)}),
				Out: grant.Outcome{Kind: grant.KindRedirect, Location: 1}, Validated: true,
				Holder: grant.Holder{Endpoint: ep, Account: account, Ident: ep}})
			if r.Verdict == grant.Ok {
				held++
				continue
			}
			refused[r.Reason]++
			// The case opens connections to the first names of each source afterwards.
			if j < oneEach {
				t.Fatalf("name %d of source %d is refused (%s): the case connects to it", j, i, r.Reason)
			}
		}
	}
	if held < ninthHolders*9/10 || held > ninthHolders+100 {
		t.Errorf("the account holds %d Grants of %d asked, want a ninth of the pool (%d); refused: %v",
			held, oneSources*onePerSource, ninthHolders, refused)
	}
	if len(refused) != 1 || refused[grant.ReasonNodeCap] == 0 {
		t.Errorf("the share of the node's pool is not what stops the account: %v", refused)
	}
}
