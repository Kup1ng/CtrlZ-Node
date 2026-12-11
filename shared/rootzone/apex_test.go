package rootzone

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// TestApexHoldsEachRRSIGOnce pins SH14-r2-2: an RRSIG repeated byte for byte is one signature for every reader
// of the apex. Check cannot show this from outside (a valid repeat is accepted either way), so the list that the
// signature loops run over is read here. A wrong repeat of one RRSIG, padded up to the record cap, must cost
// one signature check, not thousands.
func TestApexHoldsEachRRSIGOnce(t *testing.T) {
	const sig = ". 86400 IN RRSIG DNSKEY 8 0 172800 20261210000000 20261120000000 20326 . AAAAAAAA"
	const other = ". 86400 IN RRSIG DNSKEY 8 0 172800 20261210000000 20261120000000 20326 . AAAAAAAB"
	lines := []string{other}
	for i := 0; i < 50; i++ {
		lines = append(lines, sig)
	}
	es, err := parseZone([]byte(strings.Join(lines, "\n")+"\n"), ".")
	if err != nil {
		t.Fatal(err)
	}
	sortEntries(es)
	if got := len(apexOf(es, ".").sigs[dns.TypeDNSKEY]); got != 2 {
		t.Fatalf("the apex holds %d RRSIGs over DNSKEY, want 2 (one copy of each)", got)
	}
}
