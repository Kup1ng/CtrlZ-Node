package listen

import (
	"crypto/tls"
	"sync/atomic"
	"testing"
)

// A session ticket is good under the certificate it was issued with. After a zone
// key change the handshake with an old ticket is a full one, so the client meets
// the new certificate, and the ticket it gets then resumes again (p4n-W6-r4-3).
// Mutations caught: the certificate is not compared (the old ticket resumes), or
// not stored in the ticket (nothing ever resumes).
func TestResumptionEndsWhenTheCertificateChanges(t *testing.T) {
	first, _ := testCert(t)
	second, _ := testCert(t) // another key, as after a zone key change
	var served atomic.Pointer[tls.Certificate]
	f := newFixture(t, func(f *fixture) {
		f.cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return served.Load(), nil }
	})
	cases := []struct {
		name string
		tr   Transport
		ver  uint16
	}{
		{"dot", DoT, 0}, {"dot-tls12", DoT, tls.VersionTLS12}, {"doh", DoH, 0}, {"doq", DoQ, 0}, {"doh3", DoH3, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// ticket connects with an empty cache and leaves it holding a ticket that
			// resumes under the certificate now served.
			ticket := func() *anyKeyCache {
				cache := &anyKeyCache{}
				if _, err := dialResume(f, c.tr, testSNI, cache, c.ver); err != nil {
					t.Fatal(err)
				}
				if cache.count() == 0 {
					t.Fatal("the server issued no session ticket: the test measured nothing")
				}
				return cache
			}
			served.Store(&first)
			old := ticket()
			if resumed, err := dialResume(f, c.tr, testSNI, old, c.ver); err != nil || !resumed {
				t.Fatalf("same certificate: resumed=%v err=%v", resumed, err)
			}
			served.Store(&second)
			if resumed, err := dialResume(f, c.tr, testSNI, old, c.ver); err != nil || resumed {
				t.Fatalf("after the key change: resumed=%v err=%v", resumed, err)
			}
			if resumed, err := dialResume(f, c.tr, testSNI, ticket(), c.ver); err != nil || !resumed {
				t.Fatalf("a ticket issued under the new certificate: resumed=%v err=%v", resumed, err)
			}
		})
	}
}
