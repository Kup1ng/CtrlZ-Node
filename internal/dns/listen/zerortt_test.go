package listen

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// 0-RTT is off on both QUIC listeners (D51, D52; T-549): early data can be replayed, so a client
// that holds a session ticket gets the resumption and nothing before the handshake is done.
// TestDoQNoZeroRTT is the older check, of DoQ alone, and it does not look whether the client held a
// ticket at all, so a server that stopped issuing them would pass it. Here the second connection
// must have resumed.
//
// Mutation caught: Allow0RTT true in newQUICBase (quic.go). The control is the same client against a
// bare quic-go listener that allows early data: it fails the test when the client stops offering it,
// as a quic-go bump could make it do, which would leave the refusal above proving nothing.
func TestZeroRTTIsRefused(t *testing.T) {
	f := newFixture(t, withTransports(DoQ, DoH3))
	for _, c := range []struct {
		tr   Transport
		alpn string
	}{{DoQ, "doq"}, {DoH3, "h3"}} {
		t.Run(c.tr.String(), func(t *testing.T) {
			st := dialTwice(t, f.addr(c.tr), f.tlsConf("", c.alpn))
			if !st.TLS.DidResume {
				t.Fatal("the second connection did not resume: the test measured nothing")
			}
			if st.Used0RTT {
				t.Fatal("0-RTT was accepted")
			}

			cert, pool := testCert(t)
			ln, err := quic.ListenAddr("127.0.0.1:0",
				&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{c.alpn}},
				&quic.Config{Allow0RTT: true})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			conf := f.tlsConf("", c.alpn)
			conf.RootCAs = pool
			if st := dialTwice(t, ln.Addr().String(), conf); !st.Used0RTT {
				t.Fatalf("control: a listener that allows 0-RTT got none from this client (resumed %v)", st.TLS.DidResume)
			}
		})
	}
}

// dialTwice connects with quic.DialAddrEarly, waits until the client holds a session ticket, closes,
// connects again with the same cache, and returns the state of the second connection once its
// handshake is done.
func dialTwice(t *testing.T, addr string, conf *tls.Config) quic.ConnectionState {
	t.Helper()
	cache := &anyKeyCache{}
	conf.ClientSessionCache = cache
	dial := func() *quic.Conn {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := quic.DialAddrEarly(ctx, addr, conf, &quic.Config{})
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-conn.HandshakeComplete():
		case <-conn.Context().Done():
			t.Fatalf("the connection ended in its handshake: %v", context.Cause(conn.Context()))
		case <-ctx.Done():
			t.Fatal("the handshake did not complete")
		}
		return conn
	}
	first := dial()
	// The ticket arrives after the handshake.
	for end := time.Now().Add(3 * time.Second); cache.count() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no session ticket arrived: the test would measure nothing")
		}
	}
	_ = first.CloseWithError(0, "")
	second := dial()
	defer func() { _ = second.CloseWithError(0, "") }()
	return second.ConnectionState()
}
