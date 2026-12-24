package dns

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/resolve/account"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
)

// accountSpy notes under which account each name is asked of the backend.
type accountSpy struct {
	*fakeBackend
	mu    sync.Mutex
	asked map[string]account.ID
	from  map[string]account.Source
}

func (s *accountSpy) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error) {
	if id, ok := account.From(ctx); ok {
		s.mu.Lock()
		s.asked[strings.ToLower(req.Question[0].Name)] = id
		s.from[strings.ToLower(req.Question[0].Name)] = account.SourceFrom(ctx)
		s.mu.Unlock()
	}
	return s.fakeBackend.Exchange(ctx, req)
}

// Every lookup made for an Endpoint carries its account, which is what the upstream
// clients share their streams by: two tenants' lookups count apart, and two Endpoints of
// one tenant count together. Mutations caught: no account on the context (one tenant may
// take every stream), the Endpoint id in place of the account where the record has one,
// and the Domain Test left out.
func TestLookupsCarryTheAccount(t *testing.T) {
	one, two := bytes.Repeat([]byte{0xa1}, 16), bytes.Repeat([]byte{0xa2}, 16)
	w := newWorldTuned(t, func(in *image.Input, _ func(string, []byte, [32]byte)) {
		in.Endpoints[[16]byte(bytes.Repeat([]byte{epA}, 16))].AccountHash = one
		in.Endpoints[[16]byte(bytes.Repeat([]byte{epB}, 16))].AccountHash = two
		in.Endpoints[[16]byte(bytes.Repeat([]byte{epG}, 16))].AccountHash = one
	})
	spy := &accountSpy{fakeBackend: w.back, asked: map[string]account.ID{}, from: map[string]account.Source{}}
	w.res.Backend = spy

	w.dot(epA, "allow.example.com", dns.TypeA)
	w.dot(epB, "www.example.com", dns.TypeA)
	w.dot(epG, "mail.example.com", dns.TypeA)
	w.h.DomainTest(context.Background(), &hubv1.DomainTest{EndpointId: bytes.Repeat([]byte{epB}, 16), QnameWire: wn("tested.example.com"), Qtype: uint32(dns.TypeA)})

	spy.mu.Lock()
	defer spy.mu.Unlock()
	for name, want := range map[string][]byte{
		"allow.example.com.": one, "www.example.com.": two, "mail.example.com.": one, "tested.example.com.": two,
	} {
		got, ok := spy.asked[name]
		if !ok || !bytes.Equal(got[:], want) {
			t.Errorf("%s was asked under %x (%v), want %x", name, got, ok, want)
		}
	}
}

// Every lookup of an Endpoint says which source of the account it is, and whether that
// source may be spoofed: what one source and the unverified may take of the account's
// share. Mutations caught: no Endpoint on the context (one device counts as all of its
// tenant), UDP with no cookie taken for proven, and a validated or stream query taken
// for spoofable.
func TestLookupsCarryTheirSource(t *testing.T) {
	w := newWorld(t)
	spy := &accountSpy{fakeBackend: w.back, asked: map[string]account.ID{}, from: map[string]account.Source{}}
	w.res.Backend = spy

	yes, no := true, false
	claimed := "127.0.0." + itoa(int(epB)) // epB: everything but ads passes
	// The first query, over TCP, validates the claim, so that UDP is answered.
	w.call(qopt{t: listen.TCP, src: claimed}, "first.example.com", dns.TypeA)
	w.call(qopt{t: listen.UDP, src: claimed, validated: &no}, "www.example.com", dns.TypeA)
	w.call(qopt{t: listen.UDP, src: claimed, validated: &yes}, "mail.example.com", dns.TypeA)

	spy.mu.Lock()
	defer spy.mu.Unlock()
	ep := [16]byte(bytes.Repeat([]byte{epB}, 16))
	for name, unverified := range map[string]bool{
		"first.example.com.": false, "www.example.com.": true, "mail.example.com.": false,
	} {
		got, ok := spy.from[name]
		if !ok || got != (account.Source{Endpoint: ep, Unverified: unverified}) {
			t.Errorf("%s was asked from %+v (%v), want the Endpoint with unverified %v", name, got, ok, unverified)
		}
	}
}
