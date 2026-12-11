package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
)

// G-NG2-7: wanted.json is the agent's file and its ids reach a root terminal and xray.failed, so
// an id that is not 32 lowercase hex characters, or a file with more configs than a node holds,
// is an unreadable file: an error that blames nothing, and the test is never started.
func TestCheckWantedRefusesIdsThatAreNotHexAndTooManyConfigs(t *testing.T) {
	cfg := func(ids ...string) []byte {
		var recs []map[string]any
		for _, id := range ids {
			recs = append(recs, map[string]any{"id": id, "loc": 1, "frag": []byte("{}")})
		}
		b, _ := json.Marshal(map[string]any{"configs": recs})
		return b
	}
	var many []string
	for i := 0; i <= sock.MaxLocationConfigs; i++ {
		many = append(many, fmt.Sprintf("%032x", i))
	}
	bad := [][]byte{
		cfg("\x1b]0;x\x07\nv26.10.31"),
		cfg(strings.Repeat("A", 32)), // uppercase is not the form idHex writes
		cfg(strings.Repeat("a", 30)),
		cfg(strings.Repeat("a", 34)),
		cfg(fmt.Sprintf("%032x", 1), "zz"),
		cfg(many...),
	}
	for i, w := range bad {
		// A nil Ctl would panic if any config reached the test.
		failed, err := CheckWanted(context.Background(), nil, xrayrun.Layout{}, "", "v26.10.31", w)
		if err == nil || len(failed) != 0 {
			t.Fatalf("case %d: got %v, %v", i, failed, err)
		}
	}
}
