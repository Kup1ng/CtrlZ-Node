package proxylab

import (
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// The parts of the lab's measurements that are plain arithmetic on bytes and figures. They carry no
// build tag, so that the ordinary job, which cannot run the lab, still tests them.

// ---- the DNS line (p4b-proxy 15.7)

const (
	// slowAnswer is the added part of the DNS line: an answer over it is counted as slow, and it is
	// what the node may add to a miss over a query that goes past it.
	slowAnswer = 50 * time.Millisecond
	// controlFit is the most the queries past the node may take for the node's share of a miss to be
	// told: a fifth of the added part. It is the lab's own figure, not a bound on the node.
	controlFit = 10 * time.Millisecond
)

// dnsHalves is one window of the normal tenant's DNS, taken apart: what dns answers by itself (a
// Redirect), what waits for the lab's resolver (a name never asked), and the control that goes to
// that resolver past the node.
type dnsHalves struct {
	All, Redirect, Miss, Past time.Duration // p99 of each
	PastSent, PastOK          int
}

// fit says that the control can be believed: all but one in a hundred answered, and fast.
func (h dnsHalves) fit() bool {
	return h.PastSent > 0 && h.PastOK*100 >= h.PastSent*99 && h.Past <= controlFit
}

// judge holds the window to the DNS line and returns what it breaks; limit is the larger of three
// times the baseline and the baseline plus slowAnswer.
//
// What the node answers by itself is held to limit always. A miss also waits for the lab's
// resolver, so it is judged by what the node adds to it, as long as the control is fit. Where the
// control is not fit, that share cannot be told: the window then passes only when the line holds as
// written, every query together, and otherwise fails as the lab's fault. It is never passed by a
// slow control.
func (h dnsHalves) judge(limit time.Duration) []string {
	var out []string
	if h.Redirect > limit {
		out = append(out, fmt.Sprintf("the node's own answers: p99 %v over %v", h.Redirect, limit))
	}
	switch {
	case h.fit():
		if share := h.Miss - h.Past; share > slowAnswer {
			out = append(out, fmt.Sprintf("the node's share of a miss: p99 %v against %v past the node, %v over %v",
				h.Miss, h.Past, share, slowAnswer))
		}
	case h.All > limit:
		out = append(out, fmt.Sprintf("the lab's own fault, the line is not judged: p99 %v over %v while the queries past "+
			"the node took p99 %v (%d of %d answered; they are fit up to %v)", h.All, limit, h.Past, h.PastOK, h.PastSent, controlFit))
	}
	return out
}

// ---- the lab's resolver

// resolverTTL is long enough that a name asked while a case fills the table is still cached when the
// case measures lookups: 15.7 bounds a lookup, not the wait for an upstream that 5.3 allows.
const resolverTTL = 600

// answerQuery writes into out the reply of the lab's resolver to q and returns it with the name asked,
// lower case. Every A question is answered with site, any other with an empty NOERROR; no OPT record
// is sent. It returns nil for what is not a query with one question.
func answerQuery(q, out []byte, site [4]byte) (reply []byte, name string) {
	if len(q) < 12 || q[2]&0x80 != 0 || binary.BigEndian.Uint16(q[4:]) != 1 {
		return nil, ""
	}
	var b strings.Builder
	i := 12
	for {
		if i >= len(q) {
			return nil, ""
		}
		n := int(q[i])
		i++
		if n == 0 {
			break
		}
		if n > 63 || i+n > len(q) || b.Len()+n > 254 {
			return nil, ""
		}
		b.WriteString(strings.ToLower(string(q[i : i+n])))
		b.WriteByte('.')
		i += n
	}
	if i+4 > len(q) {
		return nil, ""
	}
	isA := binary.BigEndian.Uint16(q[i:]) == 1
	i += 4
	flags := binary.BigEndian.Uint16(q[2:])
	// A response with recursion available, the opcode, RD and CD of the query.
	out = append(out[:0], q[0], q[1])
	out = binary.BigEndian.AppendUint16(out, 0x8080|flags&0x7910)
	out = append(out, 0, 1, 0, 0, 0, 0, 0, 0)
	out = append(out, q[12:i]...)
	if isA {
		out[7] = 1
		// The name is a pointer to the question's.
		out = append(out, 0xc0, 12, 0, 1, 0, 1)
		out = binary.BigEndian.AppendUint32(out, resolverTTL)
		out = append(out, 0, 4)
		out = append(out, site[:]...)
	}
	return out, b.String()
}
