package field

import (
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"
)

// Usage is printed for -h and for a bad command line. It names flags only.
const Usage = `ctrlz-field measures a test Endpoint from one operator line and writes one JSON report.
The report holds none of the addresses, names or paths given here.

Endpoint (from the panel; the report never holds them):
  --dns-ip ADDR        DNS_IP of the node (required)
  --proxy-ip ADDR      PROXY_IP of the node (required)
  --free-ip ADDR       FREE_IP of the node, free Plain DNS on 53 (optional)
  --fallback-ip ADDR   DNS_IP of the pair other node, for the failover run (optional)
  --name NAME          Endpoint host name, the default of the three below
  --doh-name NAME  --dot-name NAME  --doq-name NAME
  --doh-path PATH      DoH path, default /dns-query

Lists:
  --names FILE         redirected names for the sni part, one a line (first 200 are used)
  --exit-list FILE     "LABEL KIND NAME" a line, KIND loopback or metadata (exits part)
  --injection-names FILE   names the DPI answers itself (default: four well known ones)
  --resolver ADDR[:PORT]   a resolver of this line to ask directly (repeatable)
  --dns-name NAME  --blocked-name NAME  --nogrant-name NAME

Run:
  --line LABEL         your label of this line, written in the report (no Endpoint data)
  --out FILE           report file (default ctrlz-field-<time>.json)
  --parts a,b,...      reach, injection, sni, exits, ttl, proxyblock, cgnat (default all)
  --ca-file FILE       extra root certificates (PEM);  --insecure skips verification
  --no-resolv-conf     do not read the resolvers of this laptop from /etc/resolv.conf
  --timeout D  --parallel N  --repeat N
  --mark-wait D        pause at each mark for us to read the node (default 15s)
  --mark-enter         wait for Enter at each mark instead
  --wait-claim D       wait up to D for the line to be claimed (press the Endpoint claim link first)
  --host-ttl N  --ttl-window D  --ttl-step D  --failover-lead D  --failover-duration D
`

// ParseArgs turns the command line into a Config. File arguments are read here, so a
// bad file is refused before the first packet. stdin and log go into the Config.
func ParseArgs(args []string, stdin io.Reader, log io.Writer) (*Config, error) {
	fs := flag.NewFlagSet("ctrlz-field", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := &Config{Stdin: stdin, Log: log}

	var (
		dnsIP, proxyIP, freeIP, fbIP, name           string
		namesF, exitsF, injF, caF, partsF            string
		resolvers                                    multiFlag
		maxNames                                     = fs.Int("max-names", DefaultMaxNames, "")
		timeout, markWait, waitClaim, ttlStep, ttlWd time.Duration
		foLead, foRun                                time.Duration
	)
	fs.StringVar(&dnsIP, "dns-ip", "", "")
	fs.StringVar(&proxyIP, "proxy-ip", "", "")
	fs.StringVar(&freeIP, "free-ip", "", "")
	fs.StringVar(&fbIP, "fallback-ip", "", "")
	fs.StringVar(&name, "name", "", "")
	fs.StringVar(&c.DoHName, "doh-name", "", "")
	fs.StringVar(&c.DoTName, "dot-name", "", "")
	fs.StringVar(&c.DoQName, "doq-name", "", "")
	fs.StringVar(&c.DoHPath, "doh-path", DefaultDoHPath, "")
	fs.StringVar(&namesF, "names", "", "")
	fs.StringVar(&exitsF, "exit-list", "", "")
	fs.StringVar(&injF, "injection-names", "", "")
	fs.StringVar(&c.DNSName, "dns-name", "", "")
	fs.StringVar(&c.BlockedName, "blocked-name", "", "")
	fs.StringVar(&c.NoGrantName, "nogrant-name", "", "")
	fs.Var(&resolvers, "resolver", "")
	fs.StringVar(&c.Line, "line", "", "")
	fs.StringVar(&c.Out, "out", "", "")
	fs.StringVar(&partsF, "parts", "", "")
	fs.StringVar(&caF, "ca-file", "", "")
	fs.BoolVar(&c.Insecure, "insecure", false, "")
	fs.BoolVar(&c.NoSysResolvers, "no-resolv-conf", false, "")
	fs.DurationVar(&timeout, "timeout", 0, "")
	fs.IntVar(&c.Parallel, "parallel", 0, "")
	fs.IntVar(&c.Repeat, "repeat", 0, "")
	fs.DurationVar(&markWait, "mark-wait", DefaultMarkWait, "")
	fs.BoolVar(&c.MarkEnter, "mark-enter", false, "")
	fs.DurationVar(&waitClaim, "wait-claim", 0, "")
	fs.IntVar(&c.HostTTL, "host-ttl", 0, "")
	fs.DurationVar(&ttlStep, "ttl-step", 0, "")
	fs.DurationVar(&ttlWd, "ttl-window", 0, "")
	fs.DurationVar(&foLead, "failover-lead", 0, "")
	fs.DurationVar(&foRun, "failover-duration", 0, "")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() != 0 {
		return nil, errors.New("unexpected argument")
	}
	c.Timeout, c.MarkWait, c.WaitClaim = timeout, markWait, waitClaim
	c.TTLStep, c.TTLWindow, c.FailoverLead, c.FailoverDuration = ttlStep, ttlWd, foLead, foRun

	var err error
	for _, a := range []struct {
		flag string
		in   string
		out  *netip.Addr
	}{{"dns-ip", dnsIP, &c.DNSIP}, {"proxy-ip", proxyIP, &c.ProxyIP}, {"free-ip", freeIP, &c.FreeIP}, {"fallback-ip", fbIP, &c.FallbackIP}} {
		if a.in == "" {
			continue
		}
		// The value is not in the message: it is an Endpoint address.
		if *a.out, err = netip.ParseAddr(a.in); err != nil {
			return nil, fmt.Errorf("--%s is not an address", a.flag)
		}
	}
	for _, r := range resolvers {
		ap, err := parseResolver(r)
		if err != nil {
			return nil, errors.New("--resolver is not ADDR or ADDR:PORT")
		}
		c.Resolvers = append(c.Resolvers, ap)
	}

	name = normName(name)
	for _, p := range []*string{&c.DoHName, &c.DoTName, &c.DoQName} {
		if *p = normName(*p); *p == "" {
			*p = name
		}
	}
	for _, p := range []*string{&c.DNSName, &c.BlockedName, &c.NoGrantName} {
		*p = normName(*p)
	}
	for _, n := range []string{c.DoHName, c.DoTName, c.DoQName, c.DNSName, c.BlockedName, c.NoGrantName} {
		if n != "" && !validHostname(n) {
			return nil, errors.New("a host name argument is not a host name")
		}
	}

	if partsF != "" {
		c.Parts = map[string]bool{}
		known := map[string]bool{}
		for _, p := range AllParts() {
			known[p] = true
		}
		for _, p := range strings.Split(partsF, ",") {
			if p = strings.TrimSpace(p); !known[p] {
				return nil, errors.New("--parts: unknown part")
			}
			c.Parts[p] = true
		}
	}
	c.WithDefaults()

	if namesF != "" {
		if err := readFile(namesF, "--names", func(r io.Reader) (e error) {
			c.Names, c.NamesTruncated, e = ParseNames(r, *maxNames)
			return e
		}); err != nil {
			return nil, err
		}
	}
	if exitsF != "" {
		if err := readFile(exitsF, "--exit-list", func(r io.Reader) (e error) {
			c.Exits, e = ParseExits(r)
			return e
		}); err != nil {
			return nil, err
		}
	}
	if injF != "" {
		if err := readFile(injF, "--injection-names", func(r io.Reader) (e error) {
			c.InjectionNames, _, e = ParseNames(r, 0)
			return e
		}); err != nil {
			return nil, err
		}
	}
	if caF != "" {
		pem, err := os.ReadFile(caF)
		if err != nil {
			return nil, errors.New("--ca-file cannot be read")
		}
		c.RootCAs = x509.NewCertPool()
		if !c.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("--ca-file holds no certificate")
		}
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// readFile opens a list file and hands it on. Errors name the flag, not the path.
func readFile(path, flagName string, f func(io.Reader) error) error {
	fh, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%s: the file cannot be opened", flagName)
	}
	defer fh.Close()
	if err := f(fh); err != nil {
		return fmt.Errorf("%s: %w", flagName, err)
	}
	return nil
}

func parseResolver(s string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(a, 53), nil
}

// multiFlag is a repeatable string flag.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }
