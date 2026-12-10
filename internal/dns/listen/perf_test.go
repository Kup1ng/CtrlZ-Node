package listen

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// BenchmarkTCPStubQuery is the listener alone: persistent Plain TCP connections and
// a handler that answers at once. What it costs is the cost of the transport layer
// under the query path (framing, the goroutine per query, the write queue, the
// idle and stall bookkeeping), the part that any query pays, whatever the handler
// does with it. Run it with -cpuprofile when the listener changes.
func BenchmarkTCPStubQuery(b *testing.B) {
	f := newFixture(b, withTransports(TCP))
	q := mkq("www.example.org.", dns.TypeA)
	wire, _ := q.Pack()
	frame := append([]byte{byte(len(wire) >> 8), byte(len(wire))}, wire...)
	b.ReportAllocs()
	b.ResetTimer()
	var wg sync.WaitGroup
	const conns = 4
	per := b.N/conns + 1
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", f.addr(TCP))
			if err != nil {
				b.Error(err)
				return
			}
			defer c.Close()
			buf := make([]byte, 4096)
			for n := 0; n < per; n++ {
				_ = c.SetDeadline(time.Now().Add(4 * time.Second))
				if _, err := c.Write(frame); err != nil {
					b.Error(err)
					return
				}
				if _, err := readFull(c, buf[:2]); err != nil {
					b.Error(err)
					return
				}
				if _, err := readFull(c, buf[:int(buf[0])<<8|int(buf[1])]); err != nil {
					b.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func readFull(c net.Conn, p []byte) (int, error) {
	for n := 0; n < len(p); {
		m, err := c.Read(p[n:])
		if err != nil {
			return n, err
		}
		n += m
	}
	return len(p), nil
}
