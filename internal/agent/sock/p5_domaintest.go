package sock

import "errors"

// The P5 types of agent.sock (p5-analytics 10.2 step 3), the two of the Domain Test.
//
//	agent -> dns: domain_test (an event: one test for dns to run)
//	dns -> agent: domain_test_result (its answer)
//
// Both carry the marshalled hubv1 message and nothing else, as `outbound` does. Why bytes
// and not a copy of the fields: the DomainTest and the DomainTestResult have a validator in
// the shared module (wire.ValidateDomainTest, wire.ValidateDomainTestResult) that the hub
// uses too, so each end of this socket judges the message with that one rule where it
// takes it, and a second description of the fields here could only drift from it. The
// socket checks only the size, so a broken peer cannot make the other end hold more.
//
// Why events and not state slots: a test lives 10 s, so a dns that restarts has nothing to
// be handed again, and a result that cannot be sent is simply not one (the hub ends the
// test itself, 10.2 step 6).
const (
	TypeDomainTest       = "domain_test"
	TypeDomainTestResult = "domain_test_result"
)

// Caps of the two messages. MaxDomainTestWire holds a DomainTest of two 16-byte ids, a
// client label, a name of 255 bytes, a type and an address with room to spare;
// MaxDomainTestResultWire is wire.MaxDomainTestResult, the largest a result may be.
const (
	MaxDomainTestWire       = 1 << 10
	MaxDomainTestResultWire = 32 << 10
)

// DomainTest is one test for dns to run: a marshalled hubv1.DomainTest the agent has
// already checked with wire.ValidateDomainTest.
type DomainTest struct {
	Test []byte `json:"test"`
}

// DomainTestResult is dns's answer: a marshalled hubv1.DomainTestResult. The agent checks
// it with wire.ValidateDomainTestResult before it queues it for the hub.
type DomainTestResult struct {
	Result []byte `json:"res"`
}

func isP5Type(t string) bool { return t == TypeDomainTest || t == TypeDomainTestResult }

func (m *Msg) hasP5Field() bool { return m.DomainTest != nil || m.DomainTestResult != nil }

// checkP5 validates the P5 types of a Msg.
func checkP5(m *Msg) error {
	return one(m.Type,
		field{TypeDomainTest, m.DomainTest != nil, func() error {
			return sizeBetween("domain test", len(m.DomainTest.Test), MaxDomainTestWire)
		}},
		field{TypeDomainTestResult, m.DomainTestResult != nil, func() error {
			return sizeBetween("domain test result", len(m.DomainTestResult.Result), MaxDomainTestResultWire)
		}},
	)
}

func sizeBetween(name string, n, max int) error {
	if n == 0 {
		return errors.New("sock: an empty " + name)
	}
	return lenMax(name, n, max)
}
