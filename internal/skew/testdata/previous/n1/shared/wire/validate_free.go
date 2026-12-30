package wire

import (
	"bytes"
	"crypto/sha256"
	"net/netip"
	"strconv"
	"strings"

	enrollv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/enroll/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/netclass"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

const MinFreeIPNodeVersion = "1.11.0"

func NodeVersionAtLeast(v, min string) bool {
	a, apre, ok := parseSemver(v)
	if !ok {
		return false
	}
	b, bpre, ok := parseSemver(min)
	if !ok {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return !apre || bpre
}

func parseSemver(s string) (out []uint64, pre bool, ok bool) {
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '-'); i >= 0 {
		if i == len(s)-1 {
			return nil, false, false
		}
		s, pre = s[:i], true
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, false, false
	}
	out = make([]uint64, 3)
	for i, p := range parts {

		if p == "" || strings.Trim(p, "0123456789") != "" {
			return nil, false, false
		}
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, false, false
		}
		out[i] = n
	}
	return out, pre, true
}

func ValidateFreeAddrs(w string, freeBind, freeAdv, dnsBind, dnsAdv, proxyBind, proxyAdv []byte) error {
	if len(freeBind) == 0 && len(freeAdv) == 0 {
		return nil
	}
	if len(freeBind) == 0 || len(freeAdv) == 0 {
		return bad(reason.BadSection, w, "free_bind_ip and free_advertised_ip are both set or both empty")
	}
	var fb, fa netip.Addr
	for i, b := range [][]byte{freeBind, freeAdv} {
		if !validIP(b) {
			return bad(reason.BadSection, w, "free address length")
		}
		a, _ := netip.AddrFromSlice(b)

		if a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) ||
			(i == 1 && (a.IsLoopback() || a.IsLinkLocalUnicast())) {
			return bad(reason.BadSection, w, "free address class (unspecified, multicast, broadcast, or loopback or link-local advertised)")
		}
		if netclass.EmbedsIPv4(a) {
			return bad(reason.BadSection, w, "free address is an IPv4-embedding IPv6 form")
		}
		if i == 0 {
			fb = a
		} else {
			fa = a
		}
	}

	for _, b := range [][]byte{dnsBind, dnsAdv, proxyBind, proxyAdv} {
		if o, ok := netip.AddrFromSlice(b); ok && netclass.InLocalNAT64(o) {
			return bad(reason.BadSection, w, "dns or proxy address in the local-use NAT64 prefix")
		}
	}
	same := func(a netip.Addr, b []byte) bool {
		o, ok := netip.AddrFromSlice(b)
		if !ok {
			return false
		}
		if o.Unmap() == a {
			return true
		}
		for _, e := range netclass.EmbeddedV4(o) {
			if e == a {
				return true
			}
		}
		return false
	}
	if same(fb, dnsBind) || same(fb, proxyBind) {
		return bad(reason.BadSection, w, "free_bind_ip equals a dns or proxy bind address")
	}
	if same(fa, dnsAdv) || same(fa, proxyAdv) {
		return bad(reason.BadSection, w, "free_advertised_ip equals a dns or proxy advertised address")
	}
	return nil
}

func ValidateRoleHold(m *hubv1.RoleHold) error {
	if m == nil {
		return bad(reason.BadSection, "role_hold", "missing")
	}
	n := len(m.GetRoleAddrsSha256())
	if n != 0 && n != sha256.Size {
		return bad(reason.BadSection, "role_hold", "role_addrs_sha256 length")
	}
	if !m.GetHeld() && n == 0 {
		return bad(reason.BadSection, "role_hold", "a clear needs role_addrs_sha256")
	}
	return nil
}

func RoleAddrsDigest(cfg *hubv1.NodeConfig) []byte {
	if cfg == nil {
		return nil
	}
	return RoleAddrsDigestOf(cfg.GetDnsBindIp(), cfg.GetDnsAdvertisedIp(), cfg.GetFreeBindIp(), cfg.GetFreeAdvertisedIp())
}

func RoleAddrsDigestOf(dnsBind, dnsAdv, freeBind, freeAdv []byte) []byte {
	h := sha256.New()
	h.Write([]byte("ctrlz-role-addrs-v1:"))
	for _, b := range [][]byte{dnsBind, dnsAdv, freeBind, freeAdv} {
		h.Write([]byte{byte(len(b))})
		h.Write(b)
	}
	return h.Sum(nil)
}

func RoleAddrsDigestAddrs(dnsBind, dnsAdv, freeBind, freeAdv netip.Addr) []byte {
	raw := func(a netip.Addr) []byte {
		if !a.IsValid() {
			return nil
		}
		return a.Unmap().AsSlice()
	}
	return RoleAddrsDigestOf(raw(dnsBind), raw(dnsAdv), raw(freeBind), raw(freeAdv))
}

func RoleClearApplies(m *hubv1.RoleHold, applied *hubv1.NodeConfig) bool {
	if m == nil || m.GetHeld() || applied == nil {
		return false
	}
	return bytes.Equal(m.GetRoleAddrsSha256(), RoleAddrsDigest(applied))
}

func ValidateEnrollFreeAddrs(r *enrollv1.EnrollRequest) error {
	if r == nil {
		return bad(reason.BadSection, "enroll_request", "missing")
	}
	return ValidateFreeAddrs("enroll_request", r.FreeBindIp, r.FreeAdvertisedIp,
		r.DnsBindIp, r.DnsAdvertisedIp, r.ProxyBindIp, r.ProxyAdvertisedIp)
}

func RoleAddrsChanged(prev, next *hubv1.NodeConfig) bool {
	if prev == nil || next == nil {
		return true
	}
	return !bytes.Equal(prev.GetDnsBindIp(), next.GetDnsBindIp()) ||
		!bytes.Equal(prev.GetDnsAdvertisedIp(), next.GetDnsAdvertisedIp()) ||
		!bytes.Equal(prev.GetFreeBindIp(), next.GetFreeBindIp()) ||
		!bytes.Equal(prev.GetFreeAdvertisedIp(), next.GetFreeAdvertisedIp())
}
