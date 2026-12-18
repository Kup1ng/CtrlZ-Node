//go:build !ctrlz_lab

package wire

import (
	"strings"
	"testing"
)

// A release build refuses a private free_ip like any node address (SC 8a.7).
// This is a Go test and not a golden vector on purpose: a vector with a build
// tag skips in the other build, and the CI skip list would have to name it.
func TestReleaseBuildRefusesAPrivateFreeIP(t *testing.T) {
	pt := goodTable()
	pt.Nodes[0].FreeIp = []byte{10, 1, 2, 3}
	err := ValidatePairTable(pt)
	if err == nil || !strings.Contains(err.Error(), "free_ip: address class private is not allowed") {
		t.Fatalf("private free_ip in a release build: %v", err)
	}
}
