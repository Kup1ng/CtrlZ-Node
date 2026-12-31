package skew

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Target is a DNS role under test: the loopback ports of its listeners and the roots that signed
// the zone certificate.
type Target struct {
	Plain, DoT, DoH int
	Roots           *x509.CertPool
}

// Ask asks one question and gives the answer in a form two releases can be compared by: the rcode
// and the records without their TTL. A refusal to talk (no certificate, a closed connection) is
// "no answer"; its text is not compared, since it differs between hosts.
func (t Target) Ask(q Question) string {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(q.Name), dns.TypeA)
	m.RecursionDesired = true
	var r *dns.Msg
	var err error
	switch q.Via {
	case "dot":
		r, err = t.dot(q, m)
	case "doh":
		r, err = t.doh(q, m)
	case "plain":
		r, err = t.plain(q, m)
	default:
		err = errors.New("unknown transport")
	}
	if err != nil {
		return "no answer"
	}
	var rrs []string
	for _, rr := range r.Answer {
		h := rr.Header()
		h.Ttl = 0
		rrs = append(rrs, strings.Join(strings.Fields(rr.String()), " "))
	}
	sort.Strings(rrs)
	return strings.TrimSpace(dns.RcodeToString[r.Rcode] + " " + strings.Join(rrs, "; "))
}

const askTimeout = 4 * time.Second

func (t Target) tlsConfig(name string) *tls.Config {
	return &tls.Config{RootCAs: t.Roots, ServerName: name, MinVersion: tls.VersionTLS12}
}

func (t Target) dot(q Question, m *dns.Msg) (*dns.Msg, error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: askTimeout}, "tcp", fmt.Sprintf("127.0.0.1:%d", t.DoT),
		t.tlsConfig(RID(q.Endpoint)+"."+ZoneName))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	b, err := m.Pack()
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(askTimeout))
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)); err != nil {
		return nil, err
	}
	var n [2]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		return nil, err
	}
	buf := make([]byte, binary.BigEndian.Uint16(n[:]))
	if _, err := io.ReadFull(c, buf); err != nil {
		return nil, err
	}
	r := new(dns.Msg)
	return r, r.Unpack(buf)
}

func (t Target) doh(q Question, m *dns.Msg) (*dns.Msg, error) {
	host := RID(q.Endpoint) + "." + ZoneName
	addr := fmt.Sprintf("127.0.0.1:%d", t.DoH)
	tr := &http.Transport{TLSClientConfig: t.tlsConfig(host), ForceAttemptHTTP2: true, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	m.Id = 0
	b, err := m.Pack()
	if err != nil {
		return nil, err
	}
	// The URL names the loopback address so that no resolver is asked; the authority and the SNI
	// name the Endpoint.
	req, err := http.NewRequest(http.MethodPost, "https://"+addr+"/"+Token(q.Endpoint), bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Host = host
	req.Header.Set("Content-Type", "application/dns-message")
	res, err := (&http.Client{Transport: tr, Timeout: askTimeout}).Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	if err != nil || res.StatusCode != http.StatusOK {
		return nil, errors.New("no DoH answer")
	}
	r := new(dns.Msg)
	return r, r.Unpack(body)
}

// plain asks over UDP from the loopback address the Endpoint has claimed, with the server cookie a
// client must show before the node answers it.
func (t Target) plain(q Question, m *dns.Msg) (*dns.Msg, error) {
	send := func(msg *dns.Msg) (*dns.Msg, error) {
		d := &net.Dialer{Timeout: askTimeout, LocalAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, q.Endpoint)}}
		c, err := d.Dial("udp", fmt.Sprintf("127.0.0.1:%d", t.Plain))
		if err != nil {
			return nil, err
		}
		defer c.Close()
		b, err := msg.Pack()
		if err != nil {
			return nil, err
		}
		if _, err := c.Write(b); err != nil {
			return nil, err
		}
		_ = c.SetReadDeadline(time.Now().Add(askTimeout))
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		r := new(dns.Msg)
		return r, r.Unpack(buf[:n])
	}
	cookie := func(msg *dns.Msg, value string) *dns.Msg {
		out := msg.Copy()
		out.SetEdns0(1232, false)
		out.IsEdns0().Option = append(out.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: value})
		return out
	}
	first, err := send(cookie(m, "0102030405060708"))
	if err != nil {
		return nil, err
	}
	if o := first.IsEdns0(); o != nil {
		for _, opt := range o.Option {
			if ck, ok := opt.(*dns.EDNS0_COOKIE); ok {
				return send(cookie(m, ck.Cookie))
			}
		}
	}
	return first, nil
}

// Upstream is the stand-in for the node's Unbound: it answers every A question with UpstreamIP.
func Upstream() (addr string, stop func(), err error) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			if len(r.Question) == 1 && r.Question[0].Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA,
					Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP(UpstreamIP).To4()})
			}
			_ = w.WriteMsg(m)
		})}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	return pc.LocalAddr().String(), func() { _ = srv.Shutdown() }, nil
}

// FreePorts gives three ports of loopback that are free for both UDP and TCP, in a range no other
// test of this repository uses: go test runs packages side by side, and internal/querypath has
// 5380 upwards.
func FreePorts() (plain, dot, doh int, err error) {
	for base := 5360; base+2 < 5380; base += 3 {
		var held []io.Closer
		ok := true
		for p := base; p < base+3 && ok; p++ {
			a := fmt.Sprintf("127.0.0.1:%d", p)
			l, lerr := net.Listen("tcp", a)
			if lerr != nil {
				ok = false
				break
			}
			held = append(held, l)
			u, uerr := net.ListenPacket("udp", a)
			if uerr != nil {
				ok = false
				break
			}
			held = append(held, u)
		}
		for _, c := range held {
			_ = c.Close()
		}
		if ok {
			return base, base + 1, base + 2, nil
		}
	}
	return 0, 0, 0, errors.New("skew: no three free ports")
}
