package querypath

import (
	"context"
	"time"

	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

const (
	// domainTestsAtOnce bounds the tests dns runs together. The agent already admits at most
	// 32 waiting (p5-analytics 10.2 step 3); dns keeps its own bound because it must not
	// trust a peer for a limit that protects its own resolve workers, and a test the bound
	// refuses is answered `busy` like the agent's.
	domainTestsAtOnce = 32
	// domainTestLimit ends a test that the resolve path has not finished: the hub ends the
	// test 10 s after it was created, and a result later than that has no reader.
	domainTestLimit = 8 * time.Second
)

// onDomainTest takes a domain_test of the agent, on the socket's reader: it never waits, and
// the test itself runs on a goroutine of its own.
func (j *Join) onDomainTest(m *sock.Msg) {
	if m.DomainTest == nil {
		return
	}
	t := &hubv1.DomainTest{}
	if proto.Unmarshal(m.DomainTest.Test, t) != nil || wire.ValidateDomainTest(t) != nil {
		return
	}
	select {
	case j.testSlots <- struct{}{}:
	default:
		j.sendTestResult(&hubv1.DomainTestResult{TestId: t.TestId, Error: "busy"})
		return
	}
	j.env.Background(func() {
		defer func() { <-j.testSlots }()
		// A panic in the evaluation costs this test and nothing else: the hub ends it.
		defer func() { _ = recover() }()
		ctx, cancel := context.WithTimeout(j.env.Context(), domainTestLimit)
		defer cancel()
		if r := j.Handler.DomainTest(ctx, t); r != nil {
			j.sendTestResult(r)
		}
	})
}

// sendTestResult hands a result to the agent. A result that cannot be sent (the socket is
// down or full) is dropped: a test is not kept for a later stream.
func (j *Join) sendTestResult(r *hubv1.DomainTestResult) {
	b, err := proto.Marshal(r)
	if err != nil || len(b) > sock.MaxDomainTestResultWire {
		return
	}
	j.sink.Send(&sock.Msg{Type: sock.TypeDomainTestResult, DomainTestResult: &sock.DomainTestResult{Result: b}})
}
