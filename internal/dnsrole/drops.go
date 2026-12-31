package dnsrole

import (
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
)

// dropReport is how often the count of dropped datagrams is written, at most. A
// flood must cost one line a minute and not one line a datagram.
const dropReport = time.Minute

// drops counts the UDP datagrams the listeners of DNS_IP and FREE_IP drop before a
// handler sees them, which nothing else shows; a query the handler leaves unanswered
// by a rule (Require Authorized IPs) is not among them. It holds numbers only, never a name or an
// address (SC 5.2a), and writes them to the node's own log, because Heartbeat has no
// field for them.
type drops struct {
	all, full atomic.Uint64
	// seenAll and seenFull are what the lines written so far have covered; only the
	// reporter touches them.
	seenAll, seenFull uint64
	short             sync.Once
}

// observer is base with the counts of this role added to it. The listeners that
// move or open later (free.go, bind.go) copy it with the rest of their config.
func (d *drops) observer(base listen.Observer) listen.Observer {
	o := base
	o.Dropped = func(t listen.Transport) {
		d.all.Add(1)
		if base.Dropped != nil {
			base.Dropped(t)
		}
	}
	o.Overload = func(t listen.Transport) {
		d.full.Add(1)
		if base.Overload != nil {
			base.Overload(t)
		}
	}
	o.ShortBuffer = func(t listen.Transport, granted, asked int) {
		// Said once: every socket gets the same ceiling, and a free bind is retried.
		d.short.Do(func() {
			log.Printf("dns: the kernel gave a UDP socket a receive buffer of %d KiB and not %d KiB, so a burst of queries is lost sooner; net.core.rmem_max is below what the package sets", granted>>10, asked>>10)
		})
		if base.ShortBuffer != nil {
			base.ShortBuffer(t, granted, asked)
		}
	}
	return o
}

// report writes one line when something was dropped since the last one.
func (d *drops) report() {
	// full is read first: a datagram is added to all before it is added to full.
	full, all := d.full.Load(), d.all.Load()
	if all == d.seenAll {
		return
	}
	// A datagram between its two adds is in all alone; its other half goes into the next line.
	overload := min(full-d.seenFull, all-d.seenAll)
	log.Printf("dns: %d UDP datagrams dropped by the listeners since the last such line, %d of them because the query path was full", all-d.seenAll, overload)
	d.seenAll, d.seenFull = all, d.seenFull+overload
}

// start reports every interval until stop, which writes what is left and waits.
func (d *drops) start(every time.Duration) (stop func()) {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				d.report()
			case <-quit:
				d.report()
				return
			}
		}
	}()
	return func() {
		close(quit)
		<-done
	}
}
