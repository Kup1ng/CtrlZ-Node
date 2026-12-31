package field

import (
	"context"
	"fmt"
	"runtime"
	"time"
)

// Run takes the parts of the config in order and returns the report. A part that is
// cut short by ctx leaves what it measured; the report says it was interrupted.
func Run(ctx context.Context, c *Config) *Report {
	started := time.Now().UTC()
	rep := &Report{
		Tool: "ctrlz-field", Version: toolVersion, Line: c.Line,
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		Started: started.Format(time.RFC3339),
		HasFree: c.FreeIP.IsValid(), HasFall: c.FallbackIP.IsValid(),
	}
	for _, p := range AllParts() {
		if c.Parts[p] {
			rep.Parts = append(rep.Parts, p)
		}
	}
	m := newMarker(c)
	rep.Claim = c.checkClaim(ctx)

	// part runs f between the before and after marks of the cgnat part.
	part := func(name string, f func()) {
		if !c.Parts[name] || ctx.Err() != nil {
			return
		}
		fmt.Fprintf(c.Log, "part %s\n", name)
		end := m.Around(ctx, name)
		f()
		end()
	}
	part(PartReach, func() { rep.Reach = c.RunReach(ctx) })
	part(PartInjection, func() { rep.Injection = c.RunInjection(ctx) })
	part(PartSNI, func() { rep.SNI = c.RunSNI(ctx) })
	part(PartExits, func() { rep.Exits = c.RunExits(ctx) })
	part(PartTTL, func() { rep.TTL = c.RunTTL(ctx, m) })
	part(PartProxyBlock, func() { rep.ProxyBlock = c.RunProxyBlock(ctx, m) })

	if c.NamesTruncated {
		rep.Notes = append(rep.Notes, fmt.Sprintf("the names list was cut to the first %d", len(c.Names)))
	}
	if ctx.Err() != nil {
		rep.Notes = append(rep.Notes, "interrupted: the parts after the last one shown were not run")
	}
	rep.Marks = m.all()
	rep.Finished = time.Now().UTC().Format(time.RFC3339)
	return rep
}

// checkClaim asks Plain DNS on DNS_IP once. Since D82 it answers only a claimed
// source and REFUSES the rest, so a REFUSED means the owner has not pressed the claim
// link of the test Endpoint from this line: it is not a block. With WaitClaim the tool
// asks again every 5 s until the line is claimed or the time is up.
func (c *Config) checkClaim(ctx context.Context) *ClaimReport {
	q := &Querier{c}
	start := time.Now()
	told := false
	for {
		r := q.Ask(ctx, PlainUDP, c.DNSIP, c.DNSName)
		state := "claimed"
		switch {
		case !r.OK():
			state = "unreachable"
		case r.Rcode == 5:
			state = "unclaimed"
		}
		waited := time.Since(start)
		if state != "unclaimed" || waited >= c.WaitClaim || ctx.Err() != nil {
			if state == "unclaimed" {
				fmt.Fprintln(c.Log, "Plain DNS answered REFUSED: this line is not claimed (this is not a block). Open the claim link of the test Endpoint in a browser on this computer, then run again, or use --wait-claim.")
			}
			return &ClaimReport{State: state, WaitedS: float64(int(waited.Seconds()*10)) / 10}
		}
		if !told {
			fmt.Fprintln(c.Log, "This line is not claimed yet: open the claim link of the test Endpoint in a browser on this computer. Waiting.")
			told = true
		}
		sleep(ctx, 5*time.Second)
	}
}
