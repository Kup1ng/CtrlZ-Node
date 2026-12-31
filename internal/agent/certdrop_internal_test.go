package agent

// The line about dropped CertBundles (p4-nodes 7.3, lane PROXYPLACES).

import (
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/control"
)

// boundAlerts holds a line back while full is set, as the one-a-minute bound does.
type boundAlerts struct {
	full    bool
	written []alert.Alert
}

func (b *boundAlerts) Alert(a alert.Alert) { b.TryAlert(a) }
func (b *boundAlerts) Clear(string)        {}
func (b *boundAlerts) TryClear(string) bool {
	return true
}

func (b *boundAlerts) TryAlert(a alert.Alert) bool {
	if b.full {
		return false
	}
	b.written = append(b.written, a)
	return true
}

// Mutations: a line that was held back counted as said; a line at every sweep; the two
// counts swapped or one of them left out.
func TestDroppedBundlesAreSaidOnceWithBothCounts(t *testing.T) {
	al := &boundAlerts{}
	a := &Agent{al: al}
	a.sayDroppedBundles(control.Stats{})
	if len(al.written) != 0 {
		t.Fatalf("a line with nothing dropped: %v", al.written)
	}
	al.full = true
	a.sayDroppedBundles(control.Stats{ZoneCertsDropped: 2, BlockCertsDropped: 5})
	al.full = false
	a.sayDroppedBundles(control.Stats{ZoneCertsDropped: 2, BlockCertsDropped: 7})
	a.sayDroppedBundles(control.Stats{ZoneCertsDropped: 2, BlockCertsDropped: 7})
	a.sayDroppedBundles(control.Stats{ZoneCertsDropped: 3, BlockCertsDropped: 7})
	a.sayDroppedBundles(control.Stats{ZoneCertsDropped: 3, BlockCertsDropped: 9})
	want := []string{"2 of a zone, 7 block intermediates", "1 of a zone, 0 block intermediates",
		"0 of a zone, 2 block intermediates"}
	if len(al.written) != len(want) {
		t.Fatalf("%d lines, want %d: %v", len(al.written), len(want), al.written)
	}
	for i, w := range want {
		if got := al.written[i]; got.Code != alert.CertBundlesDropped || !strings.HasSuffix(got.Detail, w) {
			t.Errorf("line %d is %q %q, want the counts %q", i, got.Code, got.Detail, w)
		}
	}
}
