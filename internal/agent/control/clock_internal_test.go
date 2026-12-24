package control

import (
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// NODE-STATE-2. Catches: the time of a ServerTime kept as Unix nanoseconds, which
// drops the monotonic reading; after a node clock set back, a stalled stream would
// then not be cut for the length of the step. A wall-only step cannot be made from a
// test, so what is asserted is the reading that survives one (Round(0) strips it).
func TestServerTimeIsKeptWithItsMonotonicReading(t *testing.T) {
	c := New(Config{})
	c.dispatch(&hubv1.HubMessage{Body: &hubv1.HubMessage_ServerTime{ServerTime: &hubv1.ServerTime{Now: time.Now().Unix()}}})
	at := c.lastST.Load()
	if at == nil {
		t.Fatal("the ServerTime was not taken")
	}
	if *at == at.Round(0) {
		t.Fatal("kept without its monotonic reading")
	}
}
