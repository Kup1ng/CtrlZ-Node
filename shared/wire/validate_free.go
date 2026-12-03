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

// MinFreeIPNodeVersion is the first node release that serves free DNS on its
// own third address (D82, contract 5.2b, Mixed versions). A node below it keeps
// the free path on DNS_IP, where a claim can identify a free user, so the hub
// refuses to switch free DNS on while an active node reports less, and sends
// FreeDnsOff to one that goes back to it. It follows the shared contract
// version of the change that introduced the field.
//
// The gate reads Heartbeat.node_version and EnrollRequest.node_version, which a
// node takes from the version stamped into its binary at release time
// (-X main.version=...). A build with no stamp reports "dev" and counts as
// below the minimum on purpose: the release process must stamp a version of at
// least this one on every build that serves free DNS on its own address.
const MinFreeIPNodeVersion = "1.11.0"

// NodeVersionAtLeast compares two semantic versions of the form
// [v]MAJOR.MINOR.PATCH with an optional -prerelease and +build suffix. Build
// metadata is ignored. A pre-release is below its own release (semantic
// versioning precedence), so "1.11.0-rc1" does not meet "1.11.0": the gate
// exists to keep free DNS off on a build that still serves the free path on
// DNS_IP, and a pre-release cut before the free listener existed must fail
// closed. When the minimum is itself a pre-release, a pre-release of the same
// triple meets it. A version that does not parse counts as below any minimum,
// and an unparsable minimum is never met, so a missing or garbled
// Heartbeat.node_version cannot pass the gate by accident.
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

// parseSemver returns the numeric triple (a slice of three, not an array: the
// by-value lint keeps arrays out of results, and this one holds no secret) and
// whether a -prerelease part was present. The +build part is cut first, because
// a "-" may also occur in it.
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
		// ParseUint takes a plus sign and underscores in some bases; digits only.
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

// ValidateFreeAddrs checks the two free addresses of a node (D82, contract
// 5.2b) against the node's own other addresses, given as they travel: bind and
// advertised free address, then the dns and proxy bind and advertised ones.
// Both free addresses are empty (no third address) or both set. A set address
// is 4 or 16 bytes, is not of an embedded-IPv4 form, is not unspecified,
// multicast or the IPv4 broadcast (a wildcard bind would overlap DNS_IP and
// PROXY_IP, which the socket-based role split cannot allow), the advertised one
// is neither loopback nor link-local, and it differs from the
// node's own dns and proxy address of the same kind after netip.Addr.Unmap: the
// node tells a free query from an identified one by the socket it arrived on,
// so two roles on one bind address would mix the two paths. The dns and proxy
// addresses may be mapped forms (an agent config written by hand), so they are
// unmapped here; the free ones may not.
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
		// The class rule runs first so that "::" and an advertised "::1" are named
		// for their class. The refusals the node applies to DNS_IP (unspecified,
		// multicast) plus the broadcast. A bind may be loopback or link-local on a
		// lab host, so those two are refused for the advertised address only, which
		// tenants and free users see. An IPv6 loopback bind "::1" still fails on the
		// next check, because ::/96 is an IPv4-embedding prefix: a lab host binds the
		// free listener on 127.0.0.1 instead.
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
	// A dns or proxy address may be spelled as an IPv6 form that embeds an IPv4
	// address (NAT64, 6to4, Teredo). The free address never is, so comparing the
	// embedded IPv4 addresses too closes the alias in both directions (S-r2-6).
	// The local-use NAT64 prefix (RFC 8215) hides its IPv4 address at a layout that cannot be decoded, so a dns or proxy
	// address in it could alias a free IPv4 address and no comparison below would see it: it is refused as a whole while a
	// free address is set (S-r1-5).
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

// ValidateRoleHold checks the hub's hold message (contract 5.2b, Role check). Both values of held are meaningful. A
// clear (held=false) must carry the 32-byte digest of the addresses it was decided for, so the node can tell a stale
// clear from a current one (S-r1-4); a hold may leave it empty, and a digest of any other length is refused.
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

// RoleAddrsDigest is the SHA-256 over the four addresses the role check is about, in the order of RoleAddrsChanged,
// each with a one-byte length in front so no two address sets share a byte string. The hub puts it in a RoleHold it
// decided for cfg, and a node clears its hold only when it equals the digest of its own applied config. It is over bytes,
// as RoleAddrsChanged is, so a change of spelling is a different digest and fails closed. A nil config has no digest.
func RoleAddrsDigest(cfg *hubv1.NodeConfig) []byte {
	if cfg == nil {
		return nil
	}
	return RoleAddrsDigestOf(cfg.GetDnsBindIp(), cfg.GetDnsAdvertisedIp(), cfg.GetFreeBindIp(), cfg.GetFreeAdvertisedIp())
}

// RoleAddrsDigestOf is the digest over four byte slices, the one function RoleAddrsDigest and RoleAddrsDigestAddrs both
// end in, so there is one definition of the byte string that is hashed.
func RoleAddrsDigestOf(dnsBind, dnsAdv, freeBind, freeAdv []byte) []byte {
	h := sha256.New()
	h.Write([]byte("ctrlz-role-addrs-v1:"))
	for _, b := range [][]byte{dnsBind, dnsAdv, freeBind, freeAdv} {
		h.Write([]byte{byte(len(b))})
		h.Write(b)
	}
	return h.Sum(nil)
}

// RoleAddrsDigestAddrs is the digest the hub computes from the address columns it read for a decision, which it holds as
// netip.Addr and not as a NodeConfig. Each address is written in the one form the hub's ConfigBuilder puts in a NodeConfig:
// unmapped, then its 4 or 16 bytes, and none (an unset address) as an empty slice. A hub that built the digest from As16()
// would get a different digest from every node's own, and the node would stay held for good (S-r2-1). An address of the
// four is passed as the zero netip.Addr when the row has none.
func RoleAddrsDigestAddrs(dnsBind, dnsAdv, freeBind, freeAdv netip.Addr) []byte {
	raw := func(a netip.Addr) []byte {
		if !a.IsValid() {
			return nil
		}
		return a.Unmap().AsSlice()
	}
	return RoleAddrsDigestOf(raw(dnsBind), raw(dnsAdv), raw(freeBind), raw(freeAdv))
}

// RoleClearApplies says whether a RoleHold may lift the hold of a node whose applied config is applied: only a clear whose
// digest is the digest of that config. A hold, a missing config and any other digest return false (S-r1-4).
func RoleClearApplies(m *hubv1.RoleHold, applied *hubv1.NodeConfig) bool {
	if m == nil || m.GetHeld() || applied == nil {
		return false
	}
	return bytes.Equal(m.GetRoleAddrsSha256(), RoleAddrsDigest(applied))
}

// ValidateEnrollFreeAddrs applies ValidateFreeAddrs to an EnrollRequest, so the
// hub refuses a request with one free address and not the other, and the same
// bind and advertised rules hold at enrolment as in the NodeConfig that follows.
func ValidateEnrollFreeAddrs(r *enrollv1.EnrollRequest) error {
	if r == nil {
		return bad(reason.BadSection, "enroll_request", "missing")
	}
	return ValidateFreeAddrs("enroll_request", r.FreeBindIp, r.FreeAdvertisedIp,
		r.DnsBindIp, r.DnsAdvertisedIp, r.ProxyBindIp, r.ProxyAdvertisedIp)
}

// RoleAddrsChanged reports whether next differs from prev in any of the four
// addresses the role check is about: dns_bind_ip, dns_advertised_ip,
// free_bind_ip and free_advertised_ip. A node that has applied next must hold
// its Plain listeners until a RoleHold{held:false} arrives on a stream after it
// (contract 5.2b, Role check, S-r2-4): a stored held=false was decided for the
// addresses of prev and says nothing about next. The check is byte equality, so
// a change of spelling counts as a change and fails closed. A nil prev (no
// config applied yet) counts as changed.
func RoleAddrsChanged(prev, next *hubv1.NodeConfig) bool {
	if prev == nil || next == nil {
		return true
	}
	return !bytes.Equal(prev.GetDnsBindIp(), next.GetDnsBindIp()) ||
		!bytes.Equal(prev.GetDnsAdvertisedIp(), next.GetDnsAdvertisedIp()) ||
		!bytes.Equal(prev.GetFreeBindIp(), next.GetFreeBindIp()) ||
		!bytes.Equal(prev.GetFreeAdvertisedIp(), next.GetFreeAdvertisedIp())
}
