package resolve

import (
	"context"
	"crypto/x509"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
)

// Every encrypted client the node has toward an upstream refuses a certificate it cannot trust: one
// for another name, and one signed by an authority it does not hold. An upstream sits across a path
// that others can read and write, so a client that accepts either hands every tenant's queries, and
// the answers to them, to whoever stands there. DoT and DoQ are dnsproxy's clients, DoH and the
// three free pools are our own on crypto/tls and quic-go, so a bump of any of those libraries can
// lose the check in one of them and leave the others whole. Each row has its own control: the same
// server and the same constructor with the right name and the right root answer, so a refusal
// cannot be a server that does not work.
//
// Mutations caught, each InsecureSkipVerify true: in NewUpstream's upstream.Options (rows dot and
// doq), in the tls.Config of newDoHClient (rows doh and free doh), in tlsConfig of freepool.go (rows
// free dot and free doq). A dnsproxy or quic-go release that stops passing the server name or the
// roots on turns the rows of its clients red.
func TestUpstreamCertificateRefused(t *testing.T) {
	cert, roots := testCert(t)
	// A second self-made certificate: the same names, another key, so another authority.
	_, strangers := testCert(t)
	dot, dotHits := startDoT(t, cert)
	doh, dohSrv := startDoH(t, cert)
	doq, doqHits := startDoQ(t, cert)

	type client interface {
		Exchange(context.Context, *dns.Msg) (*dns.Msg, error)
		Close() error
	}
	identified := func(cfg Config) (client, error) { return NewUpstream(cfg) }
	free := func(cfg Config) (client, error) { return NewFreePool(cfg) }

	rows := []struct {
		name  string
		kind  commonv1.UpstreamKind
		addr  netip.AddrPort
		build func(Config) (client, error)
		hits  func() int
	}{
		{"dot", commonv1.UpstreamKind_UPSTREAM_KIND_DOT, dot, identified, dotHits.Count},
		{"doq", commonv1.UpstreamKind_UPSTREAM_KIND_DOQ, doq, identified, doqHits.Count},
		{"doh", commonv1.UpstreamKind_UPSTREAM_KIND_DOH, doh, identified, dohSrv.hits.Count},
		{"free dot", commonv1.UpstreamKind_UPSTREAM_KIND_DOT, dot, free, dotHits.Count},
		{"free doq", commonv1.UpstreamKind_UPSTREAM_KIND_DOQ, doq, free, doqHits.Count},
		{"free doh", commonv1.UpstreamKind_UPSTREAM_KIND_DOH, doh, free, dohSrv.hits.Count},
	}
	cases := []struct {
		name    string
		tlsName string
		roots   *x509.CertPool
		// refused reports whether err is the refusal this case is about. Any other error, a
		// dead server or a timeout, would pass a bare "it failed" and prove nothing.
		refused func(err error) bool
	}{
		{name: "right certificate", tlsName: testHost, roots: roots},
		{name: "wrong name", tlsName: "other.resolve.test", roots: roots, refused: func(err error) bool {
			var e x509.HostnameError
			return errors.As(err, &e)
		}},
		{name: "unknown authority", tlsName: testHost, roots: strangers, refused: func(err error) bool {
			var e x509.UnknownAuthorityError
			return errors.As(err, &e)
		}},
	}
	for _, row := range rows {
		for _, c := range cases {
			t.Run(row.name+"/"+c.name, func(t *testing.T) {
				u, err := row.build(Config{Kind: row.kind, Address: row.addr.String(), TLSName: c.tlsName,
					RootCAs: c.roots, Timeout: 5 * time.Second})
				if err != nil {
					t.Fatal(err)
				}
				defer u.Close()
				before := row.hits()
				resp, err := u.Exchange(context.Background(), query("example.com"))
				if c.refused == nil {
					if err != nil || len(resp.Answer) != 1 || row.hits() != before+1 {
						t.Fatalf("control: %v, reply %v, %d queries at the server", err, resp, row.hits()-before)
					}
					return
				}
				if err == nil || resp != nil {
					t.Fatalf("the certificate was accepted: %v", resp)
				}
				if !c.refused(err) {
					t.Fatalf("failed for another reason: %v", err)
				}
				if n := row.hits() - before; n != 0 {
					t.Fatalf("the query reached the server %d times", n)
				}
			})
		}
	}
}
