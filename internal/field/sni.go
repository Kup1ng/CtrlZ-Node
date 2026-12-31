package field

import (
	"context"
	"sync"
	"sync/atomic"
)

// The SNI part (15.8): for each redirected name and each way of asking, ask the
// Endpoint (which puts a Grant for this line source on the node), then connect to
// PROXY_IP:443 with the name as SNI, once whole and once with the ClientHello split.
// A name with no Grant is probed the same way without the question.

// sniProtos are the report keys of the five ways of asking, in report order.
var sniProtos = []struct {
	Key   string
	Proto Proto
}{{"plain", PlainUDP}, {"doh", DoH}, {"dot", DoT}, {"doq", DoQ}, {"doh3", DoH3}}

// deadAfter is the number of questions in a row that fail before a path is called
// dead for the rest of the run, so a blocked path costs seconds, not an hour of
// timeouts.
const deadAfter = 10

// SNICell is one name by one way of asking.
type SNICell struct {
	Query      string  `json:"query,omitempty"` // Kind of the question, or empty when skipped
	Rcode      int     `json:"rcode,omitempty"`
	Redirected bool    `json:"redirected,omitempty"` // the answer is PROXY_IP
	QueryMs    float64 `json:"query_ms,omitempty"`
	Skip       string  `json:"skip,omitempty"` // unclaimed, path_dead, not_redirected, no_answer
	Whole      *Probe  `json:"whole,omitempty"`
	Split      *Probe  `json:"split,omitempty"`
}

// SNIRow is one name.
type SNIRow struct {
	Name string              `json:"name"`
	By   map[string]*SNICell `json:"by"`
}

// ProbeSummary is the numbers of one way of asking and one way of sending the hello.
type ProbeSummary struct {
	Probed   int   `json:"probed"`
	TLSOK    int   `json:"tls_ok"`
	CertOK   int   `json:"cert_ok"`
	Resets   int   `json:"resets"`
	Timeouts int   `json:"timeouts"`
	Other    int   `json:"other"`
	Connect  stats `json:"connect"`
	ResetAt  stats `json:"reset_at"` // time from connect to the reset
}

// SNIReport is the SNI part.
type SNIReport struct {
	Names     int                                `json:"names"`
	Truncated bool                               `json:"names_truncated,omitempty"`
	Skipped   map[string]map[string]int          `json:"skipped,omitempty"` // by way of asking, then reason
	Summary   map[string]map[string]ProbeSummary `json:"summary"`           // by way of asking, then whole or split
	NoGrant   []NoGrantRow                       `json:"no_grant"`
	Rows      []SNIRow                           `json:"rows"`
}

// NoGrantRow is a probe of a name the Endpoint has no Grant for. The node should
// refuse it, and the bytes that come back say whether it did.
type NoGrantRow struct {
	Split     bool   `json:"split"`
	Probe     Probe  `json:"probe"`
	BytesBack int    `json:"bytes_back"`
	First     string `json:"first"`
}

func (p *Probe) addTo(connect, resetAt *[]float64, s *ProbeSummary) {
	s.Probed++
	switch p.Outcome {
	case KindOK:
		s.TLSOK++
		if p.CertOK {
			s.CertOK++
		}
		*connect = append(*connect, p.ConnectMs)
	case KindReset:
		s.Resets++
		*resetAt = append(*resetAt, p.FailMs)
		if p.ConnectMs > 0 {
			*connect = append(*connect, p.ConnectMs)
		}
	case KindTimeout:
		s.Timeouts++
	default:
		s.Other++
	}
}

// redirectedTo reports whether any address of a reply is PROXY_IP.
func (c *Config) redirectedTo(r Reply) bool {
	for _, a := range r.A {
		if a == c.ProxyIP {
			return true
		}
	}
	return false
}

// RunSNI measures every name.
func (c *Config) RunSNI(ctx context.Context) *SNIReport {
	q := &Querier{c}
	rows := make([]SNIRow, len(c.Names))
	for i, n := range c.Names {
		rows[i] = SNIRow{Name: n, By: map[string]*SNICell{}}
		for _, p := range sniProtos {
			rows[i].By[p.Key] = &SNICell{}
		}
	}
	bad := make([]atomic.Int32, len(sniProtos))

	type task struct{ row, proto int }
	ch := make(chan task)
	var wg sync.WaitGroup
	for w := 0; w < c.Parallel; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range ch {
				cell := rows[t.row].By[sniProtos[t.proto].Key]
				c.sniOne(ctx, q, sniProtos[t.proto].Proto, c.Names[t.row], &bad[t.proto], cell)
			}
		}()
	}
loop:
	for i := range c.Names {
		for j := range sniProtos {
			select {
			case ch <- task{i, j}:
			case <-ctx.Done():
				break loop
			}
		}
	}
	close(ch)
	wg.Wait()

	rep := &SNIReport{Names: len(c.Names), Truncated: c.NamesTruncated, Rows: rows,
		Summary: map[string]map[string]ProbeSummary{}, Skipped: map[string]map[string]int{}}
	for _, p := range sniProtos {
		var cw, rw, cs, rs []float64
		var sw, ss ProbeSummary
		for _, r := range rows {
			cell := r.By[p.Key]
			if cell.Skip != "" {
				if rep.Skipped[p.Key] == nil {
					rep.Skipped[p.Key] = map[string]int{}
				}
				rep.Skipped[p.Key][cell.Skip]++
			}
			if cell.Whole != nil {
				cell.Whole.addTo(&cw, &rw, &sw)
			}
			if cell.Split != nil {
				cell.Split.addTo(&cs, &rs, &ss)
			}
		}
		sw.Connect, sw.ResetAt = statsOf(cw), statsOf(rw)
		ss.Connect, ss.ResetAt = statsOf(cs), statsOf(rs)
		rep.Summary[p.Key] = map[string]ProbeSummary{"whole": sw, "split": ss}
	}
	if len(rep.Skipped) == 0 {
		rep.Skipped = nil
	}

	for i := 0; i < c.Repeat && ctx.Err() == nil; i++ {
		for _, split := range []bool{false, true} {
			pr, bc := c.ProbeTLS(ctx, c.NoGrantName, split)
			row := NoGrantRow{Split: split, Probe: pr, First: firstKind(bc)}
			if bc != nil {
				row.BytesBack = bc.n
			}
			rep.NoGrant = append(rep.NoGrant, row)
		}
	}
	return rep
}

// sniOne asks for one name by one way and, when the answer sends it to PROXY_IP,
// probes it whole and split. The Grant exists for the source of the question, so the
// probes follow at once.
func (c *Config) sniOne(ctx context.Context, q *Querier, p Proto, name string, bad *atomic.Int32, cell *SNICell) {
	if bad.Load() >= deadAfter {
		cell.Skip = "path_dead"
		return
	}
	r := q.Ask(ctx, p, c.DNSIP, name)
	cell.Query, cell.QueryMs = r.Kind, ms(r.Total)
	if !r.OK() {
		cell.QueryMs = ms(r.Failed)
		bad.Add(1)
		cell.Skip = "no_answer"
		return
	}
	bad.Store(0)
	cell.Rcode = r.Rcode
	if p == PlainUDP && r.Rcode == 5 { // REFUSED: Plain DNS answers only a claimed source (D82)
		cell.Skip = "unclaimed"
		return
	}
	cell.Redirected = c.redirectedTo(r)
	if !cell.Redirected {
		cell.Skip = "not_redirected"
		return
	}
	w, _ := c.ProbeTLS(ctx, name, false)
	s, _ := c.ProbeTLS(ctx, name, true)
	cell.Whole, cell.Split = &w, &s
}
