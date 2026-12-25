package querypath

import (
	"errors"
	"fmt"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/resolve"
)

// The identified resolver knows the upstream clients' refusal of an account's share, so
// a caller that only shared a refused fetch asks again. Mutation caught: Shed not set,
// where every account that asked a name together with a flooding one gets SERVFAIL.
func TestIdentifiedResolverAsksAgainAfterAShare(t *testing.T) {
	r := (&Join{}).identifiedResolver()
	if r.Shed == nil || !r.Shed(fmt.Errorf("%w: %w", resolve.ErrStreamShare, resolve.ErrNoPath)) || r.Shed(errors.New("timeout")) {
		t.Fatal("the refusal of a share is not told apart from a failure")
	}
}
