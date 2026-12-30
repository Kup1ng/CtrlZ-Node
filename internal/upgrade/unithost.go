package upgrade

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/nodecfg"
)

// UnitState is what `systemctl show` says about one unit.
type UnitState struct {
	Active, Sub, Result string
	NRestarts           uint64
	MainPID             int
}

// running says the unit is active and its main process runs.
func (s UnitState) running() bool { return s.Active == "active" && s.Sub == "running" }

// failedByItself says the unit failed on its own account: systemd's own result, the failed state, or
// an automatic restart. Result is "success" for a clean stop, so a stop that the agent or apply.sh
// asked for is none of these.
func (s UnitState) failedByItself() bool {
	return s.Active == "failed" || (s.Result != "" && s.Result != "success") || s.NRestarts > 0
}

// Serving is what the judgement needs to know of the node: the zones it answers, the address dns binds
// and whether the node has the third (free) address, which is what starts the second Unbound.
type Serving struct {
	// Zones are every live zone of the stored NodeConfig, one or two during a domain change. NodeConfig
	// does not mark the current zone and its list is sorted, so the first entry is the retired one for
	// half of all changes; the check needs a zone dns serves, not the current one, so it asks all of them.
	Zones []string
	DNS   netip.Addr
	Free  bool
}

// servingFromDisk reads the stored NodeConfig the way dns and the agent do (nodecfg.LoadServing), so the
// answer is the one they restarted with. The file is the agent's: it only chooses which name to ask
// for and which address to ask, never what is installed. Root reads it as it reads the request, without
// following a link, without blocking on a FIFO and with a size bound: a file the agent swapped for
// /dev/zero or a pipe would otherwise hold the node lock or the host's memory.
func servingFromDisk(configDir, agentConf string) (Serving, error) {
	read := func(dir, name string) ([]byte, error) {
		b, err := readNoLink(filepath.Join(dir, name), nodecfg.MaxFile)
		if err == nil && b == nil {
			return nil, os.ErrNotExist
		}
		return b, err
	}
	s, err := nodecfg.NewReadOnly(configDir, read).LoadServing(agentConf)
	if err != nil {
		return Serving{}, err
	}
	if s.Config == nil {
		return Serving{DNS: s.PlainBind}, nil
	}
	out := Serving{Free: len(s.Config.FreeBindIp) > 0}
	out.Zones = append([]string(nil), s.Config.Zones...)
	if ip, ok := netip.AddrFromSlice(s.Config.DnsBindIp); ok {
		out.DNS = ip.Unmap()
	}
	return out, nil
}

// systemctlShow asks systemd for the five properties the watch needs.
func systemctlShow(ctx context.Context, r Runner, unit string) (UnitState, error) {
	var out bytes.Buffer
	if err := r.Run(ctx, &out, io.Discard, "systemctl", "show", "-p", "ActiveState,SubState,Result,NRestarts,MainPID", unit); err != nil {
		return UnitState{}, errors.New("the unit cannot be read")
	}
	var s UnitState
	for _, l := range strings.Split(out.String(), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		switch k {
		case "ActiveState":
			s.Active = v
		case "SubState":
			s.Sub = v
		case "Result":
			s.Result = v
		case "NRestarts":
			s.NRestarts, _ = strconv.ParseUint(v, 10, 64)
		case "MainPID":
			s.MainPID, _ = strconv.Atoi(v)
		}
	}
	if s.Active == "" {
		return UnitState{}, errors.New("the unit gave no state")
	}
	return s, nil
}

// runsBinary says the process pid runs the file at bin now: /proc/<pid>/exe is that very file, and not
// the old inode that an install replaced. A process whose exe cannot be read is not shown to run it.
func runsBinary(proc string, pid int, bin string) bool {
	if pid <= 0 {
		return false
	}
	exe, err := os.Stat(filepath.Join(proc, strconv.Itoa(pid), "exe"))
	if err != nil {
		return false
	}
	want, err := os.Stat(bin)
	if err != nil {
		return false
	}
	return os.SameFile(exe, want)
}

// soaProbe asks addr for the SOA of zone over network ("udp" or "tcp") and takes one answer that holds
// an SOA as enough.
func soaProbe(ctx context.Context, network, addr, zone string) error {
	c := &dns.Client{Net: network, Timeout: 2 * time.Second}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(zone), dns.TypeSOA)
	m.RecursionDesired = false
	r, _, err := c.ExchangeContext(ctx, m, addr)
	if err != nil {
		return err
	}
	if r.Rcode != dns.RcodeSuccess {
		return errors.New("the answer is not NOERROR")
	}
	for _, rr := range r.Answer {
		if _, ok := rr.(*dns.SOA); ok {
			return nil
		}
	}
	return errors.New("the answer holds no SOA")
}

func hostPort(a netip.Addr, port string) string { return net.JoinHostPort(a.String(), port) }
