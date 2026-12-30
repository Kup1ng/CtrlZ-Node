package resolve

import (
	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/wiresafe"
)

// readReply parses the bytes of an upstream's reply. Every client of our own goes
// through it and none calls the library's parser, which would spend tens of
// megabytes on a hostile reply of 64 KiB (NODE-DNS-1). A reply that does not
// parse and one that costs too much are the same ErrBadReply: the query has no
// answer from this upstream, and nothing of the message may reach a log.
func readReply(b []byte) (*dns.Msg, error) {
	m := new(dns.Msg)
	if wiresafe.Reply(m, b) != nil {
		return nil, ErrBadReply
	}
	return m, nil
}
