package sock

import "errors"

const (
	TypeDomainTest       = "domain_test"
	TypeDomainTestResult = "domain_test_result"
)

const (
	MaxDomainTestWire       = 1 << 10
	MaxDomainTestResultWire = 32 << 10
)

type DomainTest struct {
	Test []byte `json:"test"`
}

type DomainTestResult struct {
	Result []byte `json:"res"`
}

func isP5Type(t string) bool { return t == TypeDomainTest || t == TypeDomainTestResult }

func (m *Msg) hasP5Field() bool { return m.DomainTest != nil || m.DomainTestResult != nil }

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
