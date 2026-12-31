package listen

// The wire check in front of the DNS library (NODE-DNS-1), on the real sockets
// of all six transports.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/wiresafe/wiretest"
)

// unreadable announces one question and has a label of a reserved type where
// the question should be: the message the wire check cannot walk.
var unreadable = []byte{0, 1, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 1, 0, 1}

var allTransports = []Transport{UDP, TCP, DoT, DoH, DoH3, DoQ}

// maxDatagram is the largest UDP payload over IPv4.
const maxDatagram = 65507

// rawSession sends bytes as they are and waits for whatever the node answers.
// Its buffers are made once, so that a measurement holds the node's cost and
// little of the client's.
type rawSession func(wire []byte) error

func (f *fixture) rawSession(t testing.TB, tr Transport) rawSession {
	t.Helper()
	buf := make([]byte, 1<<16)
	frame := make([]byte, 0, 1<<16+2)
	framed := func(wire []byte) []byte {
		return append(binary.BigEndian.AppendUint16(frame[:0], uint16(len(wire))), wire...)
	}
	reply := func(r io.Reader) error {
		if _, err := io.ReadFull(r, buf[:2]); err != nil {
			return err
		}
		_, err := io.ReadFull(r, buf[:binary.BigEndian.Uint16(buf)])
		return err
	}
	switch tr {
	case UDP:
		c, err := net.Dial("udp", f.addr(UDP))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return func(wire []byte) error {
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write(wire); err != nil {
				return err
			}
			_, err := c.Read(buf)
			return err
		}
	case TCP, DoT:
		d := &net.Dialer{Timeout: 3 * time.Second}
		var c net.Conn
		var err error
		if tr == TCP {
			c, err = d.Dial("tcp", f.addr(TCP))
		} else {
			c, err = tls.DialWithDialer(d, "tcp", f.addr(DoT), f.tlsConf(""))
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return func(wire []byte) error {
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write(framed(wire)); err != nil {
				return err
			}
			return reply(c)
		}
	case DoQ:
		qc, err := f.doqClient("")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(qc.close)
		return func(wire []byte) error {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			str, err := qc.conn.OpenStreamSync(ctx)
			if err != nil {
				return err
			}
			_ = str.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := str.Write(framed(wire)); err != nil {
				return err
			}
			if err := str.Close(); err != nil {
				return err
			}
			if err := reply(str); err != nil {
				return err
			}
			if _, err := str.Read(buf[:1]); !errors.Is(err, io.EOF) {
				return err
			}
			return nil
		}
	}
	var cl *http.Client
	var base string
	if tr == DoH {
		c := f.dohClient(true, "")
		t.Cleanup(c.closeFn)
		cl, base = c.cl, c.base
	} else {
		c := f.doh3Client("")
		t.Cleanup(c.close)
		cl, base = c.cl, c.base
	}
	return func(wire []byte) error {
		req, err := http.NewRequest("POST", base, bytes.NewReader(wire))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", dnsMessageType)
		r, err := cl.Do(req)
		if err != nil {
			return err
		}
		defer r.Body.Close()
		_, err = io.CopyBuffer(io.Discard, r.Body, buf)
		return err
	}
}

// Every hostile message costs the whole process, client included, at most
// 256 KiB on every transport; the library read the same messages at megabytes.
// Mutations: m.Unpack back at any one of the four call sites; a stream frame
// or a DoH body held past the query cap and handed on.
func TestHostileQueriesCostLittle(t *testing.T) {
	f := newFixture(t)
	const perMessage, n, windows = 256 << 10, 8, 3
	for _, tr := range allTransports {
		t.Run(tr.String(), func(t *testing.T) {
			send := f.rawSession(t, tr)
			sizes := []int{limits.MaxQuery, limits.MaxDNSMessage}
			if tr == UDP {
				sizes = []int{1399, limits.MaxQuery, maxDatagram}
			}
			for kind, build := range wiretest.Kinds {
				for _, size := range sizes {
					wire := build(size)
					// The first may open a stream or fill a pool.
					if err := send(wire); err != nil {
						t.Fatalf("%s of %d bytes: %v", kind, size, err)
					}
					// The smallest of a few windows: a stray allocation of the test
					// process raises one, a real cost raises all.
					best := ^uint64(0)
					for range windows {
						var before, after runtime.MemStats
						runtime.ReadMemStats(&before)
						for range n {
							if err := send(wire); err != nil {
								t.Fatalf("%s of %d bytes: %v", kind, size, err)
							}
						}
						runtime.ReadMemStats(&after)
						best = min(best, (after.TotalAlloc-before.TotalAlloc)/n)
					}
					t.Logf("%s of %d bytes: %d bytes a message", kind, size, best)
					if best > perMessage {
						t.Errorf("%s of %d bytes: %d bytes allocated a message, ceiling %d", kind, size, best, perMessage)
					}
				}
			}
		})
	}
}

// A query over the cap on a stream is answered FORMERR and the rest of its
// frame thrown away, so the next query on the same connection is read from its
// own first byte. Mutation: the rest of the frame not discarded.
func TestOverCapQueryKeepsTheConnection(t *testing.T) {
	f := newFixture(t)
	for _, tr := range []Transport{TCP, DoT, DoQ} {
		t.Run(tr.String(), func(t *testing.T) {
			c := f.mustDial(tr)
			for _, size := range []int{limits.MaxQuery + 1, 40000} {
				big := mkq("www.example.org.", dns.TypeA)
				big.SetEdns0(1232, false)
				o := big.IsEdns0()
				o.Option = append(o.Option, &dns.EDNS0_PADDING{Padding: make([]byte, size)})
				r, err := c.exchange(big)
				if err != nil || r.Rcode != dns.RcodeFormatError || len(r.Question) != 0 {
					t.Fatalf("%d bytes of padding: %v %v", size, r, err)
				}
				if r, err := ask(c, "www.example.org.", dns.TypeA); err != nil || !answered(r) {
					t.Fatalf("the next query: %v %v", r, err)
				}
			}
		})
	}
}

// signed is a query of name with everything a legitimate client may add: EDNS
// with DNSSEC OK, a cookie, a client subnet, a TSIG and a SIG(0).
func signed(name string) *dns.Msg {
	m := mkq(name, dns.TypeA)
	m.SetEdns0(1232, true)
	o := m.IsEdns0()
	o.Option = append(o.Option,
		&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"},
		&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(203, 0, 113, 0)})
	m.Extra = append(m.Extra,
		&dns.SIG{RRSIG: dns.RRSIG{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeSIG, Class: dns.ClassANY},
			Algorithm: dns.ECDSAP256SHA256, SignerName: "key.example.", Signature: strings.Repeat("A", 88)}},
		&dns.TSIG{Hdr: dns.RR_Header{Name: "key.example.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY},
			Algorithm: dns.HmacSHA256, TimeSigned: 1, Fudge: 300, MACSize: 32, MAC: strings.Repeat("ab", 32)})
	return m
}

// padded is m with a padding option that makes it size bytes on the wire.
func padded(t *testing.T, m *dns.Msg, size int) *dns.Msg {
	t.Helper()
	m.Compress = false
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	o := m.IsEdns0()
	o.Option = append(o.Option, &dns.EDNS0_PADDING{Padding: make([]byte, size-len(b)-4)})
	if b, err = m.Pack(); err != nil || len(b) != size {
		t.Fatal(len(b), err)
	}
	return m
}

// A legitimate client loses nothing on any transport: mixed case, EDNS flags
// and options, padding up to the cap, a TSIG and a SIG(0). Mutations: the cap
// below 4096 on any transport; the OPT or one of the two options dropped; a
// signed query refused.
func TestLegitimateClientsKeepService(t *testing.T) {
	const name = "WwW.ExAmPlE.oRg."
	f := newFixture(t)
	for _, tr := range allTransports {
		t.Run(tr.String(), func(t *testing.T) {
			c := f.mustDial(tr)
			for _, size := range []int{600, limits.MaxQuery} {
				before := len(f.stub.Requests())
				r, err := c.exchange(padded(t, signed(name), size))
				if err != nil || !answered(r) || len(r.Question) != 1 || r.Question[0].Name != name {
					t.Fatalf("%d bytes: %v %v", size, r, err)
				}
				reqs := f.stub.Requests()
				if len(reqs) != before+1 {
					t.Fatalf("%d bytes: the handler saw %d queries", size, len(reqs)-before)
				}
				got := reqs[before].Msg
				o := got.IsEdns0()
				if o == nil || !o.Do() || o.UDPSize() != 1232 || len(got.Extra) != 1 {
					t.Fatalf("%d bytes: the handler got %v", size, got)
				}
				var codes []uint16
				for _, x := range o.Option {
					codes = append(codes, x.Option())
				}
				if !slices.Equal(codes, []uint16{dns.EDNS0COOKIE, dns.EDNS0SUBNET}) {
					t.Fatalf("%d bytes: options %v", size, codes)
				}
			}
		})
	}
}

// A name of L13 with EDNS, a cookie and a TSIG is exempt while its source is
// over every query limit: the wire check runs first and costs it nothing.
// Mutation: a limit moved ahead of the check, or a signed query taken as not
// ours.
func TestExemptNameWithExtrasUnderEveryLimit(t *testing.T) {
	reg := scaled(limits.Default(), 1000)
	for i := range reg {
		if reg[i].Acts == limits.ActsQuery {
			reg[i].Rate, reg[i].Burst = 0.0001, 1
		}
	}
	f := newFixture(t, withRegistry(reg))
	for _, tr := range allTransports {
		t.Run(tr.String(), func(t *testing.T) {
			c := f.mustDial(tr)
			// Non-exempt queries until one is stopped; TCP 53 has no key of a
			// source, so there the node-wide limits may not be reached.
			for range 3 {
				if _, err := ask(c, "www.example.org.", dns.TypeA); err != nil && tr != UDP {
					t.Fatal(err)
				}
			}
			r, err := c.exchange(signed(rid(3)))
			if err != nil || !answered(r) {
				t.Fatalf("an exempt name: %v %v", r, err)
			}
		})
	}
	stopped := 0
	f.obs.mu.Lock()
	for _, n := range f.obs.stopped {
		stopped += n
	}
	f.obs.mu.Unlock()
	if stopped == 0 {
		t.Fatal("no limit was in force, so the test proves nothing")
	}
}

// DoH takes a query of exactly the cap and refuses one byte more with 413, as a
// POST and as a dns= parameter. Mutation: a body cap other than limits.MaxQuery.
func TestDoHQueryCap(t *testing.T) {
	f := newFixture(t)
	h2, h3 := f.dohClient(true, ""), f.doh3Client("")
	t.Cleanup(h2.closeFn)
	t.Cleanup(h3.close)
	for name, do := range map[string]func(*dns.Msg, string) (*http.Response, error){
		"DoH":  func(m *dns.Msg, method string) (*http.Response, error) { return dohDo(h2.cl, h2.base, m, method, nil) },
		"DoH3": func(m *dns.Msg, method string) (*http.Response, error) { return dohDo(h3.cl, h3.base, m, method, nil) },
	} {
		for _, method := range []string{"POST", "GET"} {
			for size, want := range map[int]int{limits.MaxQuery: http.StatusOK, limits.MaxQuery + 1: http.StatusRequestEntityTooLarge} {
				r, err := do(padded(t, signed("www.example.org."), size), method)
				if err != nil {
					t.Fatalf("%s %s of %d bytes: %v", name, method, size, err)
				}
				_, _ = io.Copy(io.Discard, r.Body)
				r.Body.Close()
				if r.StatusCode != want {
					t.Errorf("%s %s of %d bytes: %d, want %d", name, method, size, r.StatusCode, want)
				}
			}
		}
	}
}

// N14 (p4-nodes 11.2): no code of the listeners hands a message of the network
// to the library's parser; wiresafe.Query does it.
func TestListenersNeverUnpackThemselves(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	call := regexp.MustCompile(`\.(Unpack\w*|ReadMsg\w*)\(`)
	read := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		read++
		if m := call.Find(src); m != nil {
			t.Errorf("%s calls %s: every client message goes through wiresafe.Query", name, m)
		}
	}
	if read < 8 {
		t.Fatalf("only %d files read", read)
	}
}
