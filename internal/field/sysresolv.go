package field

import (
	"bufio"
	"net/netip"
	"os"
	"runtime"
	"strings"
)

// systemResolvers reads the resolvers this laptop uses from /etc/resolv.conf, so the
// TTL part can ask them directly and see the TTL they hand out. Windows has no such
// file and the Go standard library has no portable call for it: there the owner gives
// the resolvers of the line with --resolver, and the report says none were found.
func systemResolvers() []netip.AddrPort {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []netip.AddrPort
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 2 || fl[0] != "nameserver" {
			continue
		}
		if a, err := netip.ParseAddr(fl[1]); err == nil {
			out = append(out, netip.AddrPortFrom(a, 53))
		}
		if len(out) == 3 {
			break
		}
	}
	return out
}
