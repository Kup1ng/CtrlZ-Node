package dnsrole

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// A domain_test is an event for the query path: it reaches the hook and leaves the sync steps
// alone, which take a lock a slow image swap can hold (p5-analytics 10.2).
func TestDomainTestGoesToTheHookAndNotToTheSyncSteps(t *testing.T) {
	e := newEnv()
	var hooked, applied int
	e.OnMessage(func(m *sock.Msg) {
		if m.Type == sock.TypeDomainTest {
			hooked++
		}
	})
	e.OnApply(func(string) { applied++ })
	e.apply(&sock.Msg{Type: sock.TypeDomainTest, DomainTest: &sock.DomainTest{Test: []byte("t")}}, "", nil, nil)
	if hooked != 1 || applied != 0 {
		t.Fatalf("hook %d, sync steps %d", hooked, applied)
	}
	// A state message still reaches the sync steps, so the check above is about the type.
	e.apply(&sock.Msg{Type: sock.TypeRoleHold, RoleHold: &sock.RoleHold{Held: true}}, "", nil, nil)
	if applied != 1 {
		t.Fatalf("a role hold did not reach the sync steps (%d)", applied)
	}
}
