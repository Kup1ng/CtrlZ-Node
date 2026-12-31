package proxylab

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"sync"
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

// ---- the fill of the Grants

// fillRate is the rate at which the case grants fills the table, in new names a second. p4b-proxy
// 15.7, "The rate of the fill", says why this one; a change of it is made there first.
const fillRate = 4000

// fillReached says at what rate n questions went out in took, and whether that fill may be judged as
// one at rate. A client that could not keep up loads the node less than the case says it does, so a
// fill short of its rate by more than a twentieth fails the case instead of passing it easily.
func fillReached(n int64, took time.Duration, rate int) (perSecond float64, ok bool) {
	if took <= 0 {
		return 0, false
	}
	perSecond = float64(n) / took.Seconds()
	return perSecond, perSecond*20 >= float64(rate)*19
}

// pacer lets an event through at a fixed rate, without bursts after a stall longer than 100 ms.
type pacer struct {
	mu   sync.Mutex
	gap  time.Duration
	next time.Time
}

func newPacer(perSecond int) *pacer { return &pacer{gap: time.Second / time.Duration(perSecond)} }

func (p *pacer) wait() {
	p.mu.Lock()
	now := time.Now()
	if p.next.Before(now.Add(-100 * time.Millisecond)) {
		p.next = now.Add(-100 * time.Millisecond)
	}
	at := p.next
	p.next = p.next.Add(p.gap)
	p.mu.Unlock()
	if d := time.Until(at); d > 0 {
		time.Sleep(d)
	}
}

// ---- the lab's own dialer and load

// errNoWorker is a dial that no worker of the lab's dialer took in the dial's own time. It is the
// lab's own fault and is never to be read as a timeout of the network: a filtered address and a
// starved client would else look the same (run 4 of the lab).
var errNoWorker = errors.New("no worker of the lab's dialer took the dial in its time")

// handOver gives job to a worker within ctx, the context the dial itself then runs under, so that the
// wait for a worker is inside the dial's limit and a dial never waits without end.
func handOver(ctx context.Context, jobs chan<- func(), job func()) error {
	select {
	case jobs <- job:
		return nil
	case <-ctx.Done():
		return errNoWorker
	}
}

// openAttempts bounds the opens of the background load that are in flight, and lets a case wait for
// those begun before a moment, so that opens made under a fault are not judged in the window after it.
type openAttempts struct {
	places chan struct{}
	mu     sync.Mutex
	epoch  *sync.WaitGroup
}

func newOpenAttempts(n int) *openAttempts {
	return &openAttempts{places: make(chan struct{}, n), epoch: new(sync.WaitGroup)}
}

// begin takes a place without waiting for one; done ends the attempt. ok is false when every place is
// taken: waiting here would turn a node that stopped accepting into a queue and a hang.
func (a *openAttempts) begin() (done func(), ok bool) {
	select {
	case a.places <- struct{}{}:
	default:
		return nil, false
	}
	a.mu.Lock()
	wg := a.epoch
	wg.Add(1)
	a.mu.Unlock()
	return func() {
		<-a.places
		wg.Done()
	}, true
}

// settle returns once every attempt begun before the call has ended.
func (a *openAttempts) settle() {
	a.mu.Lock()
	old := a.epoch
	a.epoch = new(sync.WaitGroup)
	a.mu.Unlock()
	old.Wait()
}

// ---- a case that hangs

// dumpStacks writes the stacks of the process, identical ones counted once, cut at limit bytes: the
// run 4 of the lab hung with 440,000 goroutines, and their full dump was 337 MB of log.
func dumpStacks(w io.Writer, limit int) {
	var b bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&b, 1); err != nil {
		fmt.Fprintf(w, "no stacks: %v\n", err)
		return
	}
	out := b.Bytes()
	if len(out) > limit {
		_, _ = w.Write(out[:limit])
		fmt.Fprintf(w, "\n... %d bytes of stacks left out\n", len(out)-limit)
		return
	}
	_, _ = w.Write(out)
}

// ---- what the kernel counted

// parseConntrackStat sums, over the processors, the columns of /proc/net/stat/nf_conntrack: a line of
// names, then a line of hexadecimal values for each processor.
func parseConntrackStat(text string) map[string]uint64 {
	m := map[string]uint64{}
	var names []string
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if names == nil {
			names = f
			continue
		}
		for i := 0; i < len(f) && i < len(names); i++ {
			v, _ := strconv.ParseUint(f[i], 16, 64)
			m[names[i]] += v
		}
	}
	return m
}

// countersRose says which counters rose from before to after, by name, or "none".
func countersRose(before, after map[string]uint64) string {
	var out []string
	for k, v := range after {
		if v > before[k] {
			out = append(out, fmt.Sprintf("%s=+%d", k, v-before[k]))
		}
	}
	if len(out) == 0 {
		return "none"
	}
	slices.Sort(out)
	return strings.Join(out, " ")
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
