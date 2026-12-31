// Command ctrlz-probe asks one DNS question over DoQ or DoH3 and prints one line. It is the
// QUIC half of the VM lab client (p6-ops 11.6): the client machine has Python 3 and its
// standard library, which has no QUIC, so client-tools.py answers plain, DoT and DoH and this
// binary answers the other two. It is a lab tool and does no work for a customer: it is built
// static, takes an address and never a name to look up, and writes no file.
//
//	ctrlz-probe --proto doq|doh3 --server IP --sni NAME --ca FILE --name QNAME [--path /dns-query] [--port N] [--timeout 5s]
//
// stdout is one line, "RCODE<TAB>FIRST_A", the shape of `client-tools.py query` (RCODE is the
// name for 0 to 5 and "RCODEn" for the rest, FIRST_A is "-" when no A record came back).
// Exit 0 means a DNS answer came back, whatever its rcode: an NXDOMAIN is an answer, and the
// judge reads the rcode. Exit 1 means none came: the line is "FAIL<TAB>-" and stderr says only
// the kind of failure (timeout, cert, ...), never an address or a name, because the client log
// of a lab run is kept. Exit 2 is a bad command line.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/field"
)

const (
	exitAnswer = 0
	exitNone   = 1
	exitUsage  = 2

	defaultTimeout = 5 * time.Second // the same as client-tools.py
	maxCAFile      = 1 << 20
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// rcodeNames is the table of client-tools.py: the judge compares these words.
var rcodeNames = map[int]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

func rcodeName(rc int) string {
	if n, ok := rcodeNames[rc]; ok {
		return n
	}
	return "RCODE" + strconv.Itoa(rc)
}

// run is main without the process: the test calls it with buffers.
func run(args []string, stdout, stderr io.Writer) int {
	fail := func(msg string) int {
		fmt.Fprintln(stderr, "ctrlz-probe: "+msg)
		fmt.Fprintln(stderr, "usage: ctrlz-probe --proto doq|doh3 --server IP --sni NAME [--ca FILE] --name QNAME [--path /dns-query] [--port N] [--timeout 5s]")
		return exitUsage
	}

	// The flag package would print a rejected value, which can be an address. Our own message
	// names the flag and nothing else.
	fs := flag.NewFlagSet("ctrlz-probe", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		proto, server, sni, caFile, name, path string
		port                                   int
		timeout                                time.Duration
	)
	fs.StringVar(&proto, "proto", "", "doq or doh3")
	fs.StringVar(&server, "server", "", "address of the node (an IP, never a name)")
	fs.StringVar(&sni, "sni", "", "TLS server name, and the host of the DoH3 URL")
	fs.StringVar(&caFile, "ca", "", "PEM file of the trusted CA; the system roots when empty")
	fs.StringVar(&name, "name", "", "name to ask for (type A)")
	fs.StringVar(&path, "path", field.DefaultDoHPath, "DoH3 path")
	fs.IntVar(&port, "port", 0, "port; 853 for doq and 443 for doh3 when 0")
	fs.DurationVar(&timeout, "timeout", defaultTimeout, "time for the whole question")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return fail("the command line does not parse")
	}

	var p field.Proto
	switch proto {
	case "doq":
		p = field.DoQ
	case "doh3":
		p = field.DoH3
	default:
		return fail("--proto must be doq or doh3")
	}
	ip, err := netip.ParseAddr(server)
	if err != nil {
		return fail("--server must be an IP address")
	}
	if sni == "" || strings.ContainsAny(sni, "/: ") {
		return fail("--sni must be a host name")
	}
	if _, ok := dns.IsDomainName(name); name == "" || !ok {
		return fail("--name must be a domain name")
	}
	if !strings.HasPrefix(path, "/") {
		return fail("--path must start with /")
	}
	if port < 0 || port > 65535 {
		return fail("--port is out of range")
	}
	if timeout < 100*time.Millisecond || timeout > time.Minute {
		return fail("--timeout must be between 100ms and 1m")
	}

	c := &field.Config{DoQName: sni, DoHName: sni, DoHPath: path, Timeout: timeout, Ports: field.DefaultPorts(), Log: io.Discard}
	if port != 0 {
		c.Ports.DoQ, c.Ports.DoH3 = port, port
	}
	if caFile != "" {
		pool, err := readCA(caFile)
		if err != nil {
			return fail(err.Error())
		}
		c.RootCAs = pool
	}

	// Ask puts the time limit (c.Timeout) on the context itself.
	r := field.NewQuerier(c).Ask(context.Background(), p, ip, name)
	if !r.OK() {
		fmt.Fprintln(stdout, "FAIL\t-")
		fmt.Fprintln(stderr, "ctrlz-probe: no answer ("+r.Kind+")")
		return exitNone
	}
	first := "-"
	if len(r.A) > 0 {
		first = r.A[0].String()
	}
	fmt.Fprintf(stdout, "%s\t%s\n", rcodeName(r.Rcode), first)
	return exitAnswer
}

// readCA reads a PEM bundle. Errors name the flag and never the path, as in ctrlz-field.
// Every certificate of the file is a trust anchor, so a file holding the issuing CA of the
// zone certificate (not only a root) is enough, as it is for the Python client.
func readCA(file string) (*x509.CertPool, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, errors.New("--ca cannot be read")
	}
	defer f.Close()
	pem, err := io.ReadAll(io.LimitReader(f, maxCAFile+1))
	if err != nil || len(pem) > maxCAFile {
		return nil, errors.New("--ca cannot be read")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("--ca holds no certificate")
	}
	return pool, nil
}
