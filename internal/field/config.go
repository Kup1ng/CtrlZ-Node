package field

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
)

// Part names, in the order a full run takes them. "cgnat" is not a measurement of its
// own: it turns on the marks (marks.go) around every other part, the moments at which
// we read the node's grant counters (p4b-proxy 4.3) over SSH. The tool never does SSH.
const (
	PartReach      = "reach"
	PartInjection  = "injection"
	PartSNI        = "sni"
	PartExits      = "exits"
	PartTTL        = "ttl"
	PartProxyBlock = "proxyblock"
	PartCGNAT      = "cgnat"
)

// AllParts lists every part in run order.
func AllParts() []string {
	return []string{PartReach, PartInjection, PartSNI, PartExits, PartTTL, PartProxyBlock, PartCGNAT}
}

// Ports are the ports of the node. The tool never takes them from the command line:
// they are fixed by the service, and only a test with a fake server on 127.0.0.1
// changes them.
type Ports struct {
	Plain     int // UDP and TCP 53 on DNS_IP and FREE_IP
	DoT       int // TCP 853
	DoH       int // TCP 443
	DoQ       int // UDP 853
	DoH3      int // UDP 443
	ProxyHTTP int // TCP 80 on PROXY_IP
	ProxyTLS  int // TCP 443 on PROXY_IP
	ProxyQUIC int // UDP 443 on PROXY_IP, closed on purpose (T-056)
}

// DefaultPorts are the ports of a node.
func DefaultPorts() Ports {
	return Ports{Plain: 53, DoT: 853, DoH: 443, DoQ: 853, DoH3: 443, ProxyHTTP: 80, ProxyTLS: 443, ProxyQUIC: 443}
}

// ExitProbe is one line of the exit list: a config of the test Endpoint, the kind of
// private address its test name resolves to, and that name.
type ExitProbe struct {
	Label string // the name the report uses for the config
	Kind  string // "loopback" (127.0.0.1) or "metadata" (169.254.169.254)
	Name  string // never written to the report
}

// Config is everything a run needs. Addresses, names and the path are secrets in the
// sense of Secrets: they are used for traffic and never written down.
type Config struct {
	Line string // the owner label for the operator line, free text

	DNSIP      netip.Addr
	ProxyIP    netip.Addr
	FreeIP     netip.Addr // optional: the node free Plain DNS address (D82)
	FallbackIP netip.Addr // optional: DNS_IP of the pair other node, for the failover run

	DoHName string
	DoTName string
	DoQName string
	DoHPath string

	NoGrantName string // a name the test Endpoint has no Grant for
	DNSName     string // an ordinary name every path must answer
	BlockedName string // a name the test Endpoint blocks, optional

	Names          []string
	NamesTruncated bool
	Exits          []ExitProbe
	InjectionNames []string
	Resolvers      []netip.AddrPort // the line own resolvers, plain on their own port

	// NoSysResolvers keeps the TTL part from reading /etc/resolv.conf.
	NoSysResolvers bool

	Parts map[string]bool

	Out      string
	Insecure bool // do not verify certificates (a lab with a self-signed one)
	RootCAs  *x509.CertPool

	Timeout  time.Duration
	Parallel int
	Repeat   int

	MarkWait  time.Duration
	MarkEnter bool
	WaitClaim time.Duration

	HostTTL          int
	TTLStep          time.Duration
	TTLWindow        time.Duration
	FailoverLead     time.Duration
	FailoverDuration time.Duration

	Ports Ports

	// Lookup is the resolver of this laptop. Tests replace it; the tool uses the Go
	// resolver, which on Windows asks the system.
	Lookup func(ctx context.Context, name string) ([]netip.Addr, error)

	// Log gets progress and the marks. Stdin is read only when MarkEnter is set.
	Log   io.Writer
	Stdin io.Reader
}

// Defaults of the numbers the flags can change.
const (
	DefaultMaxNames    = 200
	DefaultHostTTL     = 30 // HostTTL of shared-contract 8a.3
	DefaultTimeout     = 4 * time.Second
	DefaultParallel    = 8
	DefaultRepeat      = 3
	DefaultMarkWait    = 15 * time.Second
	DefaultTTLStep     = 5 * time.Second
	DefaultTTLWindow   = 40 * time.Second
	DefaultFailoverRun = 180 * time.Second
	DefaultFailoverLd  = 20 * time.Second
	DefaultDoHPath     = "/dns-query"
	DefaultNoGrantName = "nogrant.example.com"
	DefaultDNSName     = "example.com"

	toolVersion   = "1"
	maxParallel   = 64
	maxRepeat     = 20
	kindLoopback  = "loopback"
	kindMetadata  = "metadata"
	failoverAskTO = 3 * time.Second
)

// DefaultInjectionNames are names the Iranian DPI is known to answer itself with an
// address of 10.10.34.0/24. The owner can replace the list with a file.
func DefaultInjectionNames() []string {
	return []string{"twitter.com", "facebook.com", "youtube.com", "instagram.com"}
}

// WithDefaults fills every zero value that has a default.
func (c *Config) WithDefaults() {
	if c.Ports == (Ports{}) {
		c.Ports = DefaultPorts()
	}
	if c.DoHPath == "" {
		c.DoHPath = DefaultDoHPath
	}
	if c.NoGrantName == "" {
		c.NoGrantName = DefaultNoGrantName
	}
	if c.DNSName == "" {
		c.DNSName = DefaultDNSName
	}
	if len(c.InjectionNames) == 0 {
		c.InjectionNames = DefaultInjectionNames()
	}
	if c.Timeout == 0 {
		c.Timeout = DefaultTimeout
	}
	if c.Parallel == 0 {
		c.Parallel = DefaultParallel
	}
	if c.Repeat == 0 {
		c.Repeat = DefaultRepeat
	}
	if c.HostTTL == 0 {
		c.HostTTL = DefaultHostTTL
	}
	if c.TTLStep == 0 {
		c.TTLStep = DefaultTTLStep
	}
	if c.TTLWindow == 0 {
		c.TTLWindow = DefaultTTLWindow
	}
	if c.FailoverLead == 0 {
		c.FailoverLead = DefaultFailoverLd
	}
	if c.FailoverDuration == 0 {
		c.FailoverDuration = DefaultFailoverRun
	}
	if len(c.Parts) == 0 {
		c.Parts = map[string]bool{}
		for _, p := range AllParts() {
			c.Parts[p] = true
		}
	}
	if c.Lookup == nil {
		c.Lookup = systemLookup
	}
	if c.Log == nil {
		c.Log = io.Discard
	}
}

// Validate refuses a config that cannot run. Its messages name the flag, never the
// value, because they go to a terminal the owner may share.
func (c *Config) Validate() error {
	var errs []error
	need := func(ok bool, msg string) {
		if !ok {
			errs = append(errs, errors.New(msg))
		}
	}
	need(c.DNSIP.IsValid(), "--dns-ip is required")
	need(c.ProxyIP.IsValid(), "--proxy-ip is required")
	need(!c.DNSIP.IsValid() || c.DNSIP != c.ProxyIP, "--dns-ip and --proxy-ip must differ")
	need(c.DoHName != "" && c.DoTName != "" && c.DoQName != "", "--name (or --doh-name, --dot-name and --doq-name) is required")
	need(strings.HasPrefix(c.DoHPath, "/"), "--doh-path must start with /")
	need(c.Parallel >= 1 && c.Parallel <= maxParallel, fmt.Sprintf("--parallel must be 1 to %d", maxParallel))
	need(c.Repeat >= 1 && c.Repeat <= maxRepeat, fmt.Sprintf("--repeat must be 1 to %d", maxRepeat))
	need(c.Timeout >= 200*time.Millisecond, "--timeout must be at least 200ms")
	need(c.HostTTL >= 1 && c.HostTTL <= 3600, "--host-ttl must be 1 to 3600")
	need(!c.Parts[PartSNI] || len(c.Names) > 0, "--names is required for the sni part")
	need(!c.Parts[PartExits] || len(c.Exits) > 0, "--exit-list is required for the exits part")
	return errors.Join(errs...)
}

// Secrets lists every string that must not appear in the report: each address, each
// name, the id label of a name, the path and its long segments. The report is checked
// against it before it is written (report.go). Matching is case-insensitive.
func (c *Config) Secrets() []string {
	var s []string
	addr := func(a netip.Addr) {
		if a.IsValid() {
			s = append(s, a.String())
			if u := a.Unmap(); u != a {
				s = append(s, u.String())
			}
		}
	}
	addr(c.DNSIP)
	addr(c.ProxyIP)
	addr(c.FreeIP)
	addr(c.FallbackIP)
	for _, r := range c.Resolvers {
		addr(r.Addr())
	}
	for _, n := range []string{c.DoHName, c.DoTName, c.DoQName} {
		if n == "" {
			continue
		}
		s = append(s, n)
		// The first label of an Endpoint name is its id, with a "-client" suffix for a
		// client name (p4b-proxy 15.8 keeps the id out of the report).
		first, _, _ := strings.Cut(n, ".")
		// A short first label is not an id and would match inside report labels.
		if len(first) >= 6 {
			s = append(s, first)
			if id := strings.TrimSuffix(first, "-client"); len(id) >= 6 {
				s = append(s, id)
			}
			// A client name is <26-char resolver id>-<client slug> (shared-contract
			// 3.2), whatever the slug is: the bare id never appears either.
			if len(first) > 26 && first[26] == '-' {
				s = append(s, first[:26])
			}
		}
	}
	if c.DoHPath != "" && c.DoHPath != DefaultDoHPath {
		s = append(s, c.DoHPath)
		for _, seg := range strings.Split(c.DoHPath, "/") {
			if len(seg) >= 8 && seg != "dns-query" {
				s = append(s, seg)
			}
		}
	}
	for _, e := range c.Exits {
		s = append(s, e.Name)
	}
	return dedupe(lower(s))
}

func lower(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
