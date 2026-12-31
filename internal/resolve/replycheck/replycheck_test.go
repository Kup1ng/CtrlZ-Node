package replycheck

import (
	"context"
	"testing"

	"github.com/miekg/dns"
)

// The check reaches the Router through a context that other code derives from in between, and the check set last is the one
// that judges: a lookup inside a lookup (the glue of a policy answer) has its own idea of a usable reply.
func TestTheCheckOfTheNearestCallerIsTheOneThatIsCarried(t *testing.T) {
	type other struct{}
	if From(context.Background()) != nil {
		t.Fatal("a context that carries no check gave one")
	}
	answered := func(m *dns.Msg) bool { return len(m.Answer) > 0 }
	never := func(*dns.Msg) bool { return false }

	full, empty := new(dns.Msg), new(dns.Msg)
	full.Answer = []dns.RR{&dns.A{}}

	outer := With(context.Background(), answered)
	derived, cancel := context.WithCancel(context.WithValue(outer, other{}, 1))
	defer cancel()
	got := From(derived)
	if got == nil || !got(full) || got(empty) {
		t.Fatal("a derived context does not carry the check it was given")
	}
	if inner := From(With(derived, never)); inner == nil || inner(full) {
		t.Error("the check set last does not judge")
	}
	if again := From(outer); again == nil || !again(full) {
		t.Error("a check set further down changed the one of the outer lookup")
	}
}

// A caller that sets no check is the same as no caller: the Router then ends its walk by its own rule and does not call nil.
func TestANilCheckIsNoCheck(t *testing.T) {
	if From(With(context.Background(), nil)) != nil {
		t.Error("a nil check came back as one that can be called")
	}
}
