package ctrlzshared

import (
	"os"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// The embedded version is the VERSION file, it is a plain release number, and it satisfies the free-DNS gate of
// its own contract: a node that reports it passes wire.NodeVersionAtLeast(MinFreeIPNodeVersion) from 1.11.0 on.
func TestContractVersionIsTheVersionFile(t *testing.T) {
	raw, err := os.ReadFile("VERSION")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ContractVersion(), strings.TrimSpace(string(raw)); got != want || got == "" {
		t.Fatalf("ContractVersion() = %q, VERSION holds %q", got, want)
	}
	if !wire.NodeVersionAtLeast(ContractVersion(), wire.MinFreeIPNodeVersion) {
		t.Errorf("the contract version %q does not meet the free-DNS gate %q", ContractVersion(), wire.MinFreeIPNodeVersion)
	}
}
