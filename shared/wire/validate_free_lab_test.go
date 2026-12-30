//go:build ctrlz_lab

package wire

import "testing"

// A lab build accepts a private free_ip (the lab network is private) and still
// refuses a loopback one. See the release twin for why this is not a vector.
func TestLabBuildAcceptsAPrivateFreeIP(t *testing.T) {
	pt := goodTable()
	pt.Nodes[0].FreeIp = []byte{10, 1, 2, 3}
	if err := ValidatePairTable(pt); err != nil {
		t.Fatalf("private free_ip in a lab build: %v", err)
	}
	pt.Nodes[0].FreeIp = []byte{127, 0, 0, 1}
	if ValidatePairTable(pt) == nil {
		t.Fatal("loopback free_ip accepted in a lab build")
	}
}
