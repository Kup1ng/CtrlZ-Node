//go:build unboundlab && linux

package querypath_test

// The authorities and the upstream resolvers of the flood lab (flood_lab_test.go).
// Every name is made up and every address is on the loopback interface of the
// lab's own network namespace.
//
// The root (11.0.0.53) refers com, net, org, ctrlzlab and ctrlzbad to one server for
// all of them (11.0.0.54), so that Unbound's per-zone query limits are keyed as
// they are outside, and ctrlzslow to a server of its own (11.0.0.55) that answers
// after labSlow, so that its slowness is that zone's and not the others'. The
// server of 11.0.0.54 answers by the first label of a name:
//
//	ok-, id-, p-   an A record
//	rnd-           NXDOMAIN
//	big-           about 900 bytes of TXT
//	anything else  NODATA, so that a minimised query for a parent label does not
//	               cut off what is under it
//
// An id-exp- name has an A record of labShortTTL seconds. (The upstream resolvers
// also know slow-, an A record after labSlow.) It holds the hostile zones too:
//
//	x.fan.ctrlzbad      a referral to twenty name servers with no glue, none of
//	                    which exists (the fan-out of NXNSAttack)
//	cK-x.chain.ctrlzbad one CNAME a reply, up to K = labChainEnd
//	x.sec.ctrlzbad      signed, with signatures that fail before the one that
//	                    passes, under a trust anchor the lab gives both Unbounds
//	x.to10.ctrlzbad     a referral with glue into 10.0.0.0/8; tocgn into
//	                    100.64.0.0/10, tonode to the DNS_IP of another node of the
//	                    PairTable, and toctl, the control, to a public address

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"

	agentunbound "github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
)

const (
	labRootIP = "11.0.0.53"
	labTLDIP  = "11.0.0.54"
	// The server of ctrlzslow.
	labSlowIP   = "11.0.0.55"
	labSlowZone = "ctrlzslow"
	labAnswerIP = "11.0.0.80"
	labSlow     = 3 * time.Second
	labShortTTL = 3
	labChainEnd = 20
	labSecZone  = "sec.ctrlzbad."
	labDecoys   = 4

	labUpHost  = "up.ctrlzlab"
	labUpIP    = "127.0.0.5"
	labDoHPort = 8443
	labDoTPort = 8853
	labDoQPort = 8854
)

var labTLDs = map[string]bool{"com": true, "net": true, "org": true, "ctrlzlab": true, "ctrlzbad": true, labSlowZone: true}

// labZoneIP is the server of a delegated zone, given with its final dot.
func labZoneIP(zone string) string {
	if zone == labSlowZone+"." {
		return labSlowIP
	}
	return labTLDIP
}

// The families of names a proven flood asks, counted as the free Unbound asks the
// authorities for them (provenRandom), so that a case cannot pass with a free path
// that never looked one of them up.
const (
	famCom = iota
	famOrg
	famMetric
	famProbe
	famHostile
	famSlow
	famCount
)

var famNames = [famCount]string{"com", "org", "metric", "dnsotls_ds", "hostile", "slow"}

// labFamily is the family of a name in lower case, or -1.
func labFamily(name string) int {
	rnd := strings.HasPrefix(name, "rnd-")
	switch {
	case strings.HasSuffix(name, ".ctrlzbad."):
		return famHostile
	case strings.HasSuffix(name, "."+labSlowZone+".") && strings.HasPrefix(name, "slow-"):
		return famSlow
	case rnd && strings.HasSuffix(name, "-dnsotls-ds."+labMetricZone+"."):
		return famProbe
	case rnd && strings.HasSuffix(name, "."+labMetricZone+"."):
		return famMetric
	case rnd && strings.HasSuffix(name, "."+floodBase+".com."):
		return famCom
	case rnd && strings.HasSuffix(name, ".org."):
		return famOrg
	}
	return -1
}

func labA(owner, ip string, ttl uint32) dns.RR {
	return &dns.A{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP(ip).To4()}
}

func labNS(zone, host string) dns.RR {
	return &dns.NS{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300}, Ns: host}
}

func labSOA(zone string) dns.RR {
	parent := zone
	if zone == "." {
		parent = ""
	}
	return &dns.SOA{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns: "a.ctrlzns." + parent, Mbox: "hostmaster." + parent + "invalid.", Serial: 1, Refresh: 1800, Retry: 900, Expire: 604800, Minttl: 60}
}

// labSigner holds the one signed zone.
type labSigner struct {
	ksk   *dns.DNSKEY
	extra []dns.RR // published and unused: a large DNSKEY RRset
	priv  crypto.Signer
}

func newLabSigner(t testing.TB) *labSigner {
	t.Helper()
	key := func(flags uint16) (*dns.DNSKEY, crypto.Signer) {
		k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: labSecZone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
			Flags: flags, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
		p, err := k.Generate(256)
		if err != nil {
			t.Fatal(err)
		}
		return k, p.(crypto.Signer)
	}
	s := &labSigner{}
	s.ksk, s.priv = key(257)
	for range 4 {
		k, _ := key(256)
		s.extra = append(s.extra, k)
	}
	return s
}

// signed returns rrset with its signatures: decoys that do not verify, then the
// one that does.
func (s *labSigner) signed(rrset []dns.RR) []dns.RR {
	now := time.Now()
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: rrset[0].Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: rrset[0].Header().Ttl},
		Algorithm: dns.ECDSAP256SHA256, KeyTag: s.ksk.KeyTag(), SignerName: labSecZone,
		Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(24 * time.Hour).Unix())}
	if err := sig.Sign(s.priv, rrset); err != nil {
		return rrset // an unsigned answer is bogus, and the control of the lab sees that
	}
	out := append([]dns.RR(nil), rrset...)
	raw, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		return rrset
	}
	for i := range labDecoys {
		bad := *sig
		b := append([]byte(nil), raw...)
		b[i] ^= 1
		bad.Signature = base64.StdEncoding.EncodeToString(b)
		out = append(out, &bad)
	}
	return append(out, sig)
}

// labSeen is what the authorities were asked for the names the lab watches, and
// the switch that takes every authority away.
type labSeen struct {
	cut atomic.Bool
	mu  sync.Mutex
	// asked counts by name, type and which Unbound asked.
	asked map[labQuestion]int

	// forge makes every UDP query be answered by forged replies before the true
	// one, and forged counts them.
	forge  atomic.Bool
	forged atomic.Int64
	// family counts the free Unbound's questions by labFamily.
	family [famCount]atomic.Int64
	// freeFan counts the free Unbound's questions of the fan-out.
	freeFan atomic.Int64
	// fanOutside counts the questions of the fan-out that came over UDP from a port
	// outside the free Unbound's range. TCP is left out: outgoing-port-permit is not for it.
	fanOutside atomic.Int64
	// The delegated server's UDP socket and the address a resolver last asked it
	// from: a sprayer sends from the one to the other (spray).
	tld      net.PacketConn
	resolver atomic.Pointer[net.UDPAddr]

	// rrl makes the delegated server limit its NXDOMAIN replies over UDP as an
	// authority with response rate limiting does: per source and zone, past
	// labRRL a second every other one is cut to TC=1 and the rest are dropped.
	rrl                    atomic.Bool
	rrlSlipped, rrlDropped atomic.Int64
	rrlSecond              map[string]labBucket // under mu
}

const labRRL = 10

type labBucket struct {
	second int64
	n      int
}

// limited counts an NXDOMAIN reply to from, and says whether it is past the limit
// and then whether it goes out truncated or not at all.
func (s *labSeen) limited(from *net.UDPAddr, qname string) (over, slip bool) {
	labels := dns.SplitDomainName(strings.ToLower(qname))
	if len(labels) == 0 {
		return false, false
	}
	key, now := from.IP.String()+" "+labels[len(labels)-1], time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rrlSecond == nil {
		s.rrlSecond = map[string]labBucket{}
	}
	b := s.rrlSecond[key]
	if b.second != now {
		b = labBucket{second: now}
	}
	b.n++
	s.rrlSecond[key] = b
	return b.n > labRRL, b.n%2 == 0
}

// labForgedIP is what a forged reply says. No client may ever be given it.
const labForgedIP = "11.6.6.6"

// labForgery is a reply a spoofer off the path could send: the true source
// address and the question as it was asked, but an ID it has to guess.
func labForgery(r *dns.Msg, id uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Id = id
	m.Authoritative = true
	if len(r.Question) == 1 {
		m.Answer = []dns.RR{labA(r.Question[0].Name, labForgedIP, 3600)}
	}
	return m
}

type labQuestion struct {
	name  string
	qtype uint16
	free  bool
}

// labWatched says whether the authorities count a name.
func labWatched(name string) bool {
	return name == labCheckName+"." || name == labPanelName+"." || name == labMetricZone+"." || strings.HasSuffix(name, "."+labMetricZone+".")
}

func (s *labSeen) note(q dns.Question, from net.Addr) {
	name := strings.ToLower(q.Name)
	// The free Unbound sends from a port range of its own (SC 5.2a).
	port := 0
	switch a := from.(type) {
	case *net.UDPAddr:
		port = a.Port
	case *net.TCPAddr:
		port = a.Port
	}
	free := port >= agentunbound.FreePortLo && port <= agentunbound.FreePortHi
	if strings.HasSuffix(name, ".fan.ctrlzbad.") || strings.HasSuffix(name, ".nxt.ctrlzbad.") {
		if _, udp := from.(*net.UDPAddr); free {
			s.freeFan.Add(1)
		} else if udp {
			s.fanOutside.Add(1)
		}
	}
	if f := labFamily(name); f >= 0 && free {
		s.family[f].Add(1)
	}
	if !labWatched(name) {
		return
	}
	k := labQuestion{name: name, qtype: q.Qtype, free: free}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked[k]++
}

// questions is a copy of what was counted.
func (s *labSeen) questions() map[labQuestion]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.asked)
}

// labAuthority is the root server, or the server of the delegated zones.
type labAuthority struct {
	root bool
	// delay holds every reply back, as a slow authority does.
	delay time.Duration
	sec   *labSigner
	seen  *labSeen
}

func (a *labAuthority) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	if o := r.IsEdns0(); o != nil {
		m.SetEdns0(1232, o.Do())
	}
	if len(r.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(m)
		return
	}
	q := r.Question[0]
	a.seen.note(q, w.RemoteAddr())
	from, udp := w.RemoteAddr().(*net.UDPAddr)
	if udp && !a.root {
		a.seen.resolver.Store(from)
	}
	if a.seen.cut.Load() {
		return // as an authority beyond a cut link: no reply at all
	}
	// The server runs each query on a goroutine of its own, so this holds nothing
	// else up.
	time.Sleep(a.delay)
	if udp && a.seen.forge.Load() {
		// They go first, from the address the resolver's socket is connected to.
		for k := range uint16(4) {
			if w.WriteMsg(labForgery(r, r.Id+1+k)) == nil {
				a.seen.forged.Add(1)
			}
		}
	}
	if a.root {
		a.rootAnswer(m, q)
	} else {
		a.zoneAnswer(m, q)
	}
	// A reply that does not fit goes back as TC=1, and the resolver asks over TCP.
	if udp {
		size := 512
		if o := r.IsEdns0(); o != nil {
			size = min(int(o.UDPSize()), 1232)
		}
		m.Truncate(size)
		if a.seen.rrl.Load() && !a.root && m.Rcode == dns.RcodeNameError {
			if over, slip := a.seen.limited(from, q.Name); over {
				if !slip {
					a.seen.rrlDropped.Add(1)
					return
				}
				a.seen.rrlSlipped.Add(1)
				m.Truncated, m.Ns = true, nil
			}
		}
	}
	_ = w.WriteMsg(m)
}

func (a *labAuthority) rootAnswer(m *dns.Msg, q dns.Question) {
	name := strings.ToLower(q.Name)
	labels := dns.SplitDomainName(name)
	switch {
	case name == "." && q.Qtype == dns.TypeNS:
		m.Answer = []dns.RR{labNS(".", "a.ctrlzroot.")}
		m.Extra = append(m.Extra, labA("a.ctrlzroot.", labRootIP, 3600))
	case name == "a.ctrlzroot." && q.Qtype == dns.TypeA:
		m.Answer = []dns.RR{labA(q.Name, labRootIP, 3600)}
	case len(labels) > 0 && labTLDs[labels[len(labels)-1]]:
		zone := labels[len(labels)-1] + "."
		m.Authoritative = false
		m.Ns = []dns.RR{labNS(zone, "a.ctrlzns."+zone)}
		m.Extra = append(m.Extra, labA("a.ctrlzns."+zone, labZoneIP(zone), 300))
	case name == ".":
		m.Ns = []dns.RR{labSOA(".")}
	default:
		m.Rcode = dns.RcodeNameError
		m.Ns = []dns.RR{labSOA(".")}
	}
}

func (a *labAuthority) zoneAnswer(m *dns.Msg, q dns.Question) {
	name := strings.ToLower(q.Name)
	labels := dns.SplitDomainName(name)
	if len(labels) == 0 || !labTLDs[labels[len(labels)-1]] {
		m.Rcode = dns.RcodeRefused
		return
	}
	n := len(labels)
	zone := labels[n-1] + "."
	nodata := func() { m.Ns = []dns.RR{labSOA(zone)} }
	switch {
	case n == 1 && q.Qtype == dns.TypeNS:
		m.Answer = []dns.RR{labNS(q.Name, "a.ctrlzns."+zone)}
		m.Extra = append(m.Extra, labA("a.ctrlzns."+zone, labZoneIP(zone), 300))
	case n == 3 && labels[0] == "a" && labels[1] == "ctrlzns":
		if q.Qtype == dns.TypeA {
			m.Answer = []dns.RR{labA(q.Name, labZoneIP(zone), 300)}
		} else {
			nodata()
		}
	case zone == "ctrlzbad.":
		a.hostile(m, q, labels, nodata)
	case strings.HasPrefix(labels[0], "rnd-"):
		m.Rcode = dns.RcodeNameError
		nodata()
	case q.Qtype == dns.TypeA && strings.HasPrefix(labels[0], "id-exp-"):
		m.Answer = []dns.RR{labA(q.Name, labAnswerIP, labShortTTL)}
	case q.Qtype == dns.TypeA && labOK(labels[0]):
		m.Answer = []dns.RR{labA(q.Name, labAnswerIP, 300)}
	case q.Qtype == dns.TypeTXT && strings.HasPrefix(labels[0], "big-"):
		txt := &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}}
		for range 4 {
			txt.Txt = append(txt.Txt, strings.Repeat("x", 220))
		}
		m.Answer = []dns.RR{txt}
	default:
		nodata()
	}
}

func labOK(label string) bool {
	return strings.HasPrefix(label, "ok-") || strings.HasPrefix(label, "id-") || strings.HasPrefix(label, "p-")
}

func (a *labAuthority) hostile(m *dns.Msg, q dns.Question, labels []string, nodata func()) {
	n := len(labels)
	if n < 2 {
		nodata()
		return
	}
	if at, ok := labReferrals[labels[n-2]]; ok {
		cut := labels[n-2] + ".ctrlzbad."
		m.Authoritative = false
		m.Ns = []dns.RR{labNS(cut, "ns."+cut)}
		m.Extra = append(m.Extra, labA("ns."+cut, at, 300))
		return
	}
	switch labels[n-2] {
	case "fan":
		if n < 3 {
			nodata()
			return
		}
		cut := dns.Fqdn(strings.Join(labels[n-3:], "."))
		m.Authoritative = false
		for i := range 20 {
			m.Ns = append(m.Ns, labNS(cut, "ns"+strconv.Itoa(i)+"."+labels[n-3]+".nxt.ctrlzbad."))
		}
	case "nxt":
		if n >= 4 {
			m.Rcode = dns.RcodeNameError
		}
		nodata()
	case "chain":
		k, rest, ok := strings.Cut(strings.TrimPrefix(labels[0], "c"), "-")
		step, err := strconv.Atoi(k)
		switch {
		case n != 3 || !ok || err != nil:
			nodata()
		case step < labChainEnd:
			m.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
				Target: "c" + strconv.Itoa(step+1) + "-" + rest + ".chain.ctrlzbad."}}
		case q.Qtype == dns.TypeA:
			m.Answer = []dns.RR{labA(q.Name, labAnswerIP, 60)}
		default:
			nodata()
		}
	case "sec":
		apex := n == 2
		var rrs []dns.RR
		switch {
		case apex && q.Qtype == dns.TypeDNSKEY:
			for _, k := range append([]dns.RR{a.sec.ksk}, a.sec.extra...) {
				k = dns.Copy(k)
				k.Header().Name = q.Name
				rrs = append(rrs, k)
			}
		case apex && q.Qtype == dns.TypeSOA:
			rrs = []dns.RR{labSOA(labSecZone)}
		case apex && q.Qtype == dns.TypeNS:
			rrs = []dns.RR{labNS(q.Name, "a.ctrlzns.ctrlzbad.")}
		case q.Qtype == dns.TypeA:
			rrs = []dns.RR{labA(q.Name, labAnswerIP, 60)}
		}
		if rrs == nil {
			m.Ns = []dns.RR{labSOA(labSecZone)}
			return
		}
		m.Answer = a.sec.signed(rrs)
	default:
		nodata()
	}
}

func startLabAuthorities(t *testing.T, sec *labSigner) *labSeen {
	t.Helper()
	seen := &labSeen{asked: map[labQuestion]int{}}
	for _, s := range []struct {
		ip string
		h  *labAuthority
	}{{labRootIP, &labAuthority{root: true, sec: sec, seen: seen}}, {labTLDIP, &labAuthority{sec: sec, seen: seen}},
		{labSlowIP, &labAuthority{delay: labSlow, sec: sec, seen: seen}}} {
		addr := net.JoinHostPort(s.ip, "53")
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Fatalf("authority udp %s: %v", addr, err)
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("authority tcp %s: %v", addr, err)
		}
		if s.ip == labTLDIP {
			seen.tld = pc
		}
		for _, srv := range []*dns.Server{{PacketConn: pc, Handler: s.h}, {Listener: ln, Handler: s.h}} {
			started := make(chan struct{})
			srv.NotifyStartedFunc = func() { close(started) }
			go func() { _ = srv.ActivateAndServe() }()
			<-started
			t.Cleanup(func() { _ = srv.Shutdown() })
		}
	}
	return seen
}

// labUpstreamAnswer is what the lab's upstream resolver says, over any transport.
func labUpstreamAnswer(req *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionAvailable = true
	if len(req.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		return m
	}
	q := req.Question[0]
	first, _, _ := strings.Cut(strings.ToLower(q.Name), ".")
	slow := strings.HasPrefix(first, "slow-")
	switch {
	case strings.HasPrefix(first, "rnd-"):
		m.Rcode = dns.RcodeNameError
	case q.Qtype == dns.TypeA && (slow || labOK(first)):
		if slow {
			time.Sleep(labSlow)
		}
		m.Answer = []dns.RR{labA(q.Name, labAnswerIP, 300)}
	}
	return m
}

// labCert makes the lab's CA and the upstream's certificate, and writes the CA to
// a file for SSL_CERT_FILE: the node takes an upstream's trust from the system.
func labCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "flood lab ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: labUpHost}, DNSNames: []string{labUpHost},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key}, file
}

func readFramed(r io.Reader) (*dns.Msg, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	m := new(dns.Msg)
	return m, m.Unpack(b)
}

func frameMsg(m *dns.Msg) []byte {
	b, err := m.Pack()
	if err != nil {
		return nil
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
}

// startLabUpstreams serves the upstream resolver over DoH, DoT and DoQ, each
// query on a goroutine of its own so that a slow name holds only its stream.
func startLabUpstreams(t *testing.T, cert tls.Certificate) {
	t.Helper()
	at := func(port int) string { return net.JoinHostPort(labUpIP, strconv.Itoa(port)) }
	conf := func(alpn ...string) *tls.Config {
		return &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: alpn, MinVersion: tls.VersionTLS12}
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	doh, err := net.Listen("tcp", at(labDoHPort))
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{ReadHeaderTimeout: 5 * time.Second, TLSConfig: conf(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 65535)) // the node's DoH client uses POST
		req := new(dns.Msg)
		if err != nil || req.Unpack(raw) != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		out, err := labPool.answer(r.Context(), labDoHPort, r.RemoteAddr, req).Pack()
		if err != nil {
			http.Error(w, "pack", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	})}
	go func() { _ = hs.ServeTLS(doh, "", "") }()
	t.Cleanup(func() { _ = hs.Close() })

	dot, err := tls.Listen("tcp", at(labDoTPort), conf("dot"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dot.Close() })
	go func() {
		for {
			c, err := dot.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var mu sync.Mutex
				for {
					req, err := readFramed(c)
					if err != nil {
						return
					}
					go func() {
						out := frameMsg(labPool.answer(ctx, labDoTPort, c, req))
						mu.Lock()
						defer mu.Unlock()
						_, _ = c.Write(out)
					}()
				}
			}()
		}
	}()

	doq, err := quic.ListenAddr(at(labDoQPort), conf("doq"), &quic.Config{MaxIdleTimeout: time.Minute, MaxIncomingStreams: 1000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = doq.Close() })
	go func() {
		for {
			c, err := doq.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				for {
					st, err := c.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func() {
						req, err := readFramed(st)
						if err != nil {
							return
						}
						_, _ = st.Write(frameMsg(labPool.answer(ctx, labDoQPort, c, req)))
						_ = st.Close()
					}()
				}
			}()
		}
	}()
}
