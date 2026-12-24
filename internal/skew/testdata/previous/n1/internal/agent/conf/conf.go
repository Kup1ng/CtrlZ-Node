package conf

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

const (
	MinSpoolMaxBytes = 64 << 20
	MaxSpoolMaxBytes = 1 << 40
)

const DefaultHubPort = "9443"

type Agent struct {
	Hub string

	DNSBindIP, DNSAdvertisedIP     netip.Addr
	ProxyBindIP, ProxyAdvertisedIP netip.Addr

	FreeBindIP, FreeAdvertisedIP netip.Addr

	FreeOutgoingInterface netip.Addr

	PanelAddrs []netip.Addr

	SpoolMaxBytes int64
}

func (a Agent) HubHost() string {
	h, _, err := net.SplitHostPort(a.Hub)
	if err != nil {
		return strings.Trim(a.Hub, "[]")
	}
	return h
}

func (a Agent) HubAddr() string {
	if _, _, err := net.SplitHostPort(a.Hub); err == nil {
		return a.Hub
	}
	return net.JoinHostPort(strings.Trim(a.Hub, "[]"), DefaultHubPort)
}

func (a Agent) Panel() []netip.Addr {
	if len(a.PanelAddrs) > 0 {
		return a.PanelAddrs
	}
	if ip, err := netip.ParseAddr(a.HubHost()); err == nil {
		return []netip.Addr{ip}
	}
	return nil
}

func Read(path string) (Agent, error) {
	f, err := os.Open(path)
	if err != nil {
		return Agent{}, err
	}
	defer f.Close()
	return Parse(f)
}

func Parse(r io.Reader) (Agent, error) {
	var out Agent
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	line := 0
	for sc.Scan() {
		line++
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || k == "" {
			return Agent{}, fmt.Errorf("conf: line %d is not key=value", line)
		}
		if seen[k] {
			return Agent{}, fmt.Errorf("conf: %s is set twice", k)
		}
		seen[k] = true
		var err error
		addr := func(dst *netip.Addr) error {
			a, err := netip.ParseAddr(v)
			if err != nil || a.IsUnspecified() || a.IsMulticast() {
				return fmt.Errorf("conf: %s is not an address", k)
			}
			*dst = a.Unmap()
			return nil
		}
		switch k {
		case "hub":
			if v == "" || strings.ContainsAny(v, " \t/\\\"") {
				return Agent{}, errors.New("conf: hub is not a host")
			}
			out.Hub = v
		case "dns_bind_ip":
			err = addr(&out.DNSBindIP)
		case "dns_advertised_ip":
			err = addr(&out.DNSAdvertisedIP)
		case "proxy_bind_ip":
			err = addr(&out.ProxyBindIP)
		case "proxy_advertised_ip":
			err = addr(&out.ProxyAdvertisedIP)
		case "free_bind_ip":
			err = addr(&out.FreeBindIP)
		case "free_advertised_ip":
			err = addr(&out.FreeAdvertisedIP)
		case "free_outgoing_interface":
			err = addr(&out.FreeOutgoingInterface)
		case "spool_max_bytes":
			n, perr := strconv.ParseInt(v, 10, 64)
			if perr != nil || n < MinSpoolMaxBytes || n > MaxSpoolMaxBytes {
				return Agent{}, fmt.Errorf("conf: spool_max_bytes is not a number from %d to %d", MinSpoolMaxBytes, int64(MaxSpoolMaxBytes))
			}
			out.SpoolMaxBytes = n
		case "panel_addrs":
			for _, s := range strings.Split(v, ",") {
				a, perr := netip.ParseAddr(strings.TrimSpace(s))
				if perr != nil || a.IsUnspecified() || a.IsMulticast() {
					return Agent{}, errors.New("conf: panel_addrs is not a list of addresses")
				}
				out.PanelAddrs = append(out.PanelAddrs, a.Unmap())
			}
		default:
			return Agent{}, fmt.Errorf("conf: unknown key %q", k)
		}
		if err != nil {
			return Agent{}, err
		}
	}
	if err := sc.Err(); err != nil {
		return Agent{}, err
	}
	if out.Hub == "" {
		return Agent{}, errors.New("conf: hub is missing")
	}
	if !out.DNSBindIP.IsValid() {
		return Agent{}, errors.New("conf: dns_bind_ip is missing")
	}
	if out.FreeBindIP.IsValid() != out.FreeAdvertisedIP.IsValid() {
		return Agent{}, errors.New("conf: free_bind_ip and free_advertised_ip are set together or not at all")
	}
	if out.FreeBindIP.IsValid() {

		if out.FreeBindIP == out.DNSBindIP || out.FreeBindIP == out.ProxyBindIP ||
			out.FreeAdvertisedIP == out.DNSAdvertisedIP || out.FreeAdvertisedIP == out.ProxyAdvertisedIP {
			return Agent{}, errors.New("conf: a free address equals a dns or proxy address")
		}
	}
	if o := out.FreeOutgoingInterface; o.IsValid() && (o == out.FreeBindIP || o == out.FreeAdvertisedIP) {

		return Agent{}, errors.New("conf: free_outgoing_interface is a free address")
	}
	return out, nil
}
