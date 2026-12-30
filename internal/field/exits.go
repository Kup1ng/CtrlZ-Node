package field

import "context"

// ExitRow is one config of the test Endpoint tried on one port with a test name whose
// A record is a private address (127.0.0.1 or 169.254.169.254). The exit must not
// connect there, so no byte may come back (15.8, Exits; R9 of the spec).
type ExitRow struct {
	Label     string `json:"label"`
	Kind      string `json:"kind"`
	Port      int    `json:"port"`
	Result    string `json:"result"` // blocked, byte_back, no_connect, not_redirected or query_failed
	Outcome   string `json:"outcome,omitempty"`
	BytesBack int    `json:"bytes_back"`
	First     string `json:"first,omitempty"`
}

// RunExits asks for each test name by DoH (which gives this line a Grant without a
// claim), then sends a ClientHello to PROXY_IP:443 and a GET to PROXY_IP:80 and counts
// what comes back.
func (c *Config) RunExits(ctx context.Context) []ExitRow {
	q := &Querier{c}
	var rows []ExitRow
	for _, e := range c.Exits {
		if ctx.Err() != nil {
			break
		}
		base := ExitRow{Label: e.Label, Kind: e.Kind}
		r := q.Ask(ctx, DoH, c.DNSIP, e.Name)
		skip := ""
		switch {
		case !r.OK():
			skip = "query_failed"
		case !c.redirectedTo(r):
			skip = "not_redirected"
		}
		for _, port := range []int{c.Ports.ProxyTLS, c.Ports.ProxyHTTP} {
			row := base
			row.Port = port
			if skip != "" {
				row.Result = skip
				rows = append(rows, row)
				continue
			}
			var bc *byteConn
			if port == c.Ports.ProxyTLS {
				var p Probe
				p, bc = c.ProbeTLS(ctx, e.Name, false)
				row.Outcome = p.Outcome
			} else {
				row.Outcome, bc = c.ProbeHTTP(ctx, e.Name)
			}
			if bc != nil {
				row.BytesBack = bc.n
			}
			// A probe that never connected cannot say the exit refused the private
			// address: it says only that PROXY_IP did not answer, so the row is not a
			// pass of the test (a dead port would look like a block otherwise).
			if bc == nil {
				row.Result = "no_connect"
				rows = append(rows, row)
				continue
			}
			row.Result = "blocked"
			if row.BytesBack > 0 {
				row.Result = "byte_back"
				row.First = firstKind(bc)
			}
			rows = append(rows, row)
		}
	}
	return rows
}
