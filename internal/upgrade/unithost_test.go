package upgrade

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/miekg/dns"
)

type showRunner struct {
	out string
	err error
}

func (r showRunner) Run(_ context.Context, stdout, _ io.Writer, name string, args ...string) error {
	if name != "systemctl" || args[0] != "show" {
		return errors.New("unexpected command")
	}
	_, _ = stdout.Write([]byte(r.out))
	return r.err
}

func TestSystemctlShowParsesWhatTheWatchNeeds(t *testing.T) {
	out := "Result=success\nMainPID=4242\nNRestarts=3\nActiveState=active\nSubState=running\nIgnored=1\n"
	s, err := systemctlShow(context.Background(), showRunner{out: out}, "ctrlz-dns.service")
	if err != nil || s != (UnitState{Active: "active", Sub: "running", Result: "success", NRestarts: 3, MainPID: 4242}) {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := systemctlShow(context.Background(), showRunner{out: ""}, "x"); err == nil {
		t.Fatal("no state was accepted")
	}
	if _, err := systemctlShow(context.Background(), showRunner{err: errors.New("exit 1")}, "x"); err == nil {
		t.Fatal("a failed systemctl was accepted")
	}
}

// soaServer answers the SOA of its zone over UDP and TCP on one port, and what it is told to otherwise.
func soaServer(t *testing.T, rcode int, withSOA bool) string {
	t.Helper()
	// The kernel picks a free UDP port, and the TCP port of the same number may belong to another test of the run: try another pair rather
	// than skip, because the shard runner fails an unexpected skip (Node main run 50447176041 went red on exactly that).
	var pc net.PacketConn
	var ln net.Listener
	for try := 0; ; try++ {
		p, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp", p.LocalAddr().String())
		if err == nil {
			pc, ln = p, l
			break
		}
		_ = p.Close()
		if try == 49 {
			t.Fatalf("no UDP port with a free TCP twin in 50 tries: %v", err)
		}
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = rcode
		if withSOA {
			m.Answer = append(m.Answer, &dns.SOA{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 30},
				Ns: "ns1.ctrlz.test.", Mbox: "hostmaster.ctrlz.test.", Serial: 1})
		}
		_ = w.WriteMsg(m)
	})
	started := make(chan struct{}, 2)
	us := &dns.Server{PacketConn: pc, Handler: h, NotifyStartedFunc: func() { started <- struct{}{} }}
	ts := &dns.Server{Listener: ln, Handler: h, NotifyStartedFunc: func() { started <- struct{}{} }}
	go us.ActivateAndServe()
	go ts.ActivateAndServe()
	<-started
	<-started
	t.Cleanup(func() { _ = us.Shutdown(); _ = ts.Shutdown() })
	return pc.LocalAddr().String()
}

func TestSOAProbeAsksBothTransportsAndWantsASOA(t *testing.T) {
	addr := soaServer(t, dns.RcodeSuccess, true)
	for _, n := range []string{"udp", "tcp"} {
		if err := soaProbe(context.Background(), n, addr, "ctrlz.test"); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
	// An answer that is not NOERROR, and one with no SOA in it, are not the zone answering.
	for name, c := range map[string]struct {
		rcode int
		soa   bool
	}{"servfail": {dns.RcodeServerFailure, false}, "nodata": {dns.RcodeSuccess, false}} {
		a := soaServer(t, c.rcode, c.soa)
		if err := soaProbe(context.Background(), "udp", a, "ctrlz.test"); err == nil {
			t.Fatalf("%s passed", name)
		}
	}
	// Nothing listening: a refusal or a timeout, not a pass.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := l.Addr().String()
	_ = l.Close()
	if err := soaProbe(context.Background(), "tcp", dead, "ctrlz.test"); err == nil {
		t.Fatal("a closed port passed")
	}
}

func TestServingFromDiskPlainOnlyHasNoZone(t *testing.T) {
	d := t.TempDir()
	conf := d + "/agent.conf"
	write(t, conf, "hub=hub.example\ndns_bind_ip=10.0.0.5\ndns_advertised_ip=203.0.113.5\nproxy_bind_ip=10.0.0.6\nproxy_advertised_ip=203.0.113.6\n")
	s, err := servingFromDisk(d+"/config", conf)
	if err != nil || s.Zone != "" || s.DNS.String() != "10.0.0.5" || s.Free {
		t.Fatalf("%+v %v", s, err)
	}
}
