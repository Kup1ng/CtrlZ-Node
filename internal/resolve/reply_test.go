package resolve

// Hostile upstream replies (NODE-DNS-1) through every client NewUpstream and
// NewFreePool build, over real sockets.

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/wiresafe/wiretest"
)

func readFrameFrom(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeFrameTo(w io.Writer, b []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint16(make([]byte, 0, len(b)+2), uint16(len(b))), b...))
	return err
}

// plainPair binds UDP and TCP on one port of the range.
func plainPair(t testing.TB) (netip.AddrPort, net.PacketConn, net.Listener) {
	t.Helper()
	var pc net.PacketConn
	var ln net.Listener
	port := scanPorts(t, func(p int) error {
		ap := netip.AddrPortFrom(loopback, uint16(p)).String()
		var err error
		if pc, err = net.ListenPacket("udp", ap); err != nil {
			return err
		}
		if ln, err = net.Listen("tcp", ap); err != nil {
			_ = pc.Close()
		}
		return err
	})
	t.Cleanup(func() { _ = pc.Close(); _ = ln.Close() })
	return netip.AddrPortFrom(loopback, uint16(port)), pc, ln
}

// servePlainRaw answers with bytes of the test's choice: udp gives the datagrams
// to send for a query, tcp the frame for a query on the conn-th connection, nil
// to close it without an answer.
func servePlainRaw(pc net.PacketConn, ln net.Listener, udp func(q []byte) [][]byte, tcp func(conn int, q []byte) []byte) {
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			for _, out := range udp(append([]byte(nil), buf[:n]...)) {
				_, _ = pc.WriteTo(out, from)
			}
		}
	}()
	go serveFramed(ln, tcp)
}

// serveFramed answers the frames of every connection of ln.
func serveFramed(ln net.Listener, answer func(conn int, q []byte) []byte) {
	for i := 0; ; i++ {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			for {
				q, err := readFrameFrom(c)
				if err != nil {
					return
				}
				out := answer(i, q)
				if out == nil || writeFrameTo(c, out) != nil {
					return
				}
			}
		}()
	}
}

// truncated is the reply that sends a client to TCP: TC=1 and the question.
func truncated(q []byte) []byte {
	end := 12
	for q[end] != 0 {
		end += int(q[end]) + 1
	}
	b := append([]byte(nil), q[:end+5]...)
	copy(b[2:], []byte{0x87, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}) // QR, AA, TC, RD, RA; one question
	return b
}

type rawUpstreams struct {
	plain, dot, doh, doq netip.AddrPort
}

// startRawUpstreams answers every query on the four transports with what build
// gives for it; over UDP with TC=1, as a server does for a reply of this size.
func startRawUpstreams(t testing.TB, cert tls.Certificate, build func(q []byte) []byte) rawUpstreams {
	t.Helper()
	var s rawUpstreams
	answer := func(_ int, q []byte) []byte { return build(q) }

	ap, pc, ln := plainPair(t)
	s.plain = ap
	servePlainRaw(pc, ln, func(q []byte) [][]byte { return [][]byte{truncated(q)} }, answer)

	listen := func() (net.Listener, netip.AddrPort) {
		var l net.Listener
		p := scanPorts(t, func(p int) error {
			var err error
			l, err = net.Listen("tcp", netip.AddrPortFrom(loopback, uint16(p)).String())
			return err
		})
		t.Cleanup(func() { _ = l.Close() })
		return l, netip.AddrPortFrom(loopback, uint16(p))
	}

	dotLn, dot := listen()
	s.dot = dot
	go serveFramed(tls.NewListener(dotLn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}), answer)

	dohLn, doh := listen()
	s.doh = doh
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q, err := io.ReadAll(io.LimitReader(r.Body, 4096))
			if err != nil {
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(build(q))
		}),
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	go func() { _ = srv.ServeTLS(dohLn, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })

	var ql *quic.Listener
	port := scanPorts(t, func(p int) error {
		var err error
		ql, err = quic.ListenAddr(netip.AddrPortFrom(loopback, uint16(p)).String(),
			&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13},
			&quic.Config{MaxIdleTimeout: 30 * time.Second})
		return err
	})
	s.doq = netip.AddrPortFrom(loopback, uint16(port))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = ql.Close() })
	go func() {
		for {
			conn, err := ql.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				for {
					st, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func() {
						q, err := readFrameFrom(st)
						if err != nil {
							return
						}
						_ = writeFrameTo(st, build(q))
						_ = st.Close()
					}()
				}
			}()
		}
	}()
	return s
}

// bytesPerExchange is what one exchange allocates in the whole test process, the
// server side included: the smallest of a few, after one that opens what stays
// open.
func bytesPerExchange(fn func()) uint64 {
	fn()
	best := ^uint64(0)
	for range 3 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		fn()
		runtime.ReadMemStats(&after)
		best = min(best, after.TotalAlloc-before.TotalAlloc)
	}
	return best
}

// Every hostile reply of 64 KiB costs a bounded amount through every client: 8 MiB
// on our own, 16 MiB on dnsproxy's (DoQ), which parses for itself. Our own refuse
// the ones whose names are over the budget. Mutations: the library's Unpack in
// place of readReply in any one client (it takes the PTR and RP replies); HIP
// back in dns.TypeToRR (35 MB a reply).
func TestHostileRepliesCostLittle(t *testing.T) {
	cert, pool := testCert(t)
	var build atomic.Pointer[func([]byte, int) []byte]
	s := startRawUpstreams(t, cert, func(q []byte) []byte { return (*build.Load())(q, 65535) })

	const own, theirs = 8 << 20, 16 << 20
	cfg := func(kind commonv1.UpstreamKind, at netip.AddrPort) Config {
		return Config{Kind: kind, Address: at.String(), RootCAs: pool, Timeout: 20 * time.Second}
	}
	type client struct {
		name string
		x    Exchanger
		own  bool
	}
	var clients []client
	for _, k := range []struct {
		name string
		kind commonv1.UpstreamKind
		at   netip.AddrPort
		own  bool // whether NewUpstream builds our own client for the kind
	}{
		{"udp", commonv1.UpstreamKind_UPSTREAM_KIND_UDP, s.plain, true},
		{"dot", commonv1.UpstreamKind_UPSTREAM_KIND_DOT, s.dot, true},
		{"doh", commonv1.UpstreamKind_UPSTREAM_KIND_DOH, s.doh, true},
		{"doq", commonv1.UpstreamKind_UPSTREAM_KIND_DOQ, s.doq, false},
	} {
		u, err := NewUpstream(cfg(k.kind, k.at))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = u.Close() })
		p, err := NewFreePool(cfg(k.kind, k.at))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		clients = append(clients, client{k.name, u, k.own}, client{"free " + k.name, p, true})
	}

	for _, tc := range []struct {
		name  string
		build func([]byte, int) []byte
		qtype uint16
		// refused: our own clients turn the reply away. parsed: the records
		// dnsproxy's hand on, 0 when Upstream.Exchange refuses the reply after them.
		refused bool
		parsed  int
	}{
		{"HIP pointers", wiretest.HIPReply, dns.TypeHIP, false, 1},
		{"PTR records", wiretest.PTRReply, dns.TypePTR, true, 4000},
		{"RP records", wiretest.RPReply, dns.TypeRP, true, 4000},
		{"false QDCOUNT", wiretest.QDCountReply, dns.TypeA, true, 0},
	} {
		build.Store(&tc.build)
		for _, c := range clients {
			t.Run(tc.name+"/"+c.name, func(t *testing.T) {
				req := new(dns.Msg)
				req.SetQuestion(wiretest.LongName(), tc.qtype)
				var resp *dns.Msg
				var err error
				per := bytesPerExchange(func() { resp, err = c.x.Exchange(context.Background(), req) })
				limit := uint64(own)
				if !c.own {
					limit = theirs
				}
				t.Logf("%d bytes a reply", per)
				if per > limit {
					t.Errorf("%d bytes allocated for one reply, ceiling %d", per, limit)
				}
				switch {
				case (c.own && tc.refused) || tc.parsed == 0:
					if !errors.Is(err, ErrBadReply) {
						t.Fatalf("got %v, want ErrBadReply", err)
					}
				case err != nil:
					t.Fatal(err)
				case len(resp.Answer) < tc.parsed:
					t.Fatalf("%d records, want at least %d: the reply did not reach the client whole", len(resp.Answer), tc.parsed)
				case tc.qtype == dns.TypeHIP:
					// Relayed as opaque bytes (RFC 3597), not read as names.
					rr, ok := resp.Answer[0].(*dns.RFC3597)
					if !ok || rr.Hdr.Rrtype != dns.TypeHIP || len(rr.Rdata) < 100_000 {
						t.Fatalf("the HIP record came as %T", resp.Answer[0])
					}
				}
			})
		}
	}
}
