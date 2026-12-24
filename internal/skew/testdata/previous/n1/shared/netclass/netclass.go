package netclass

import "net/netip"

type Class uint8

const (
	Public Class = iota
	Private
	Loopback
	LinkLocal
	CGNAT
	Multicast
	Reserved

	Injected
)

func (c Class) String() string {
	names := [...]string{"public", "private", "loopback", "linklocal", "cgnat", "multicast", "reserved", "injected"}
	if int(c) >= len(names) {
		return "unknown"
	}
	return names[c]
}

type entry struct {
	p netip.Prefix
	c Class
}

const localNAT64 = "64:ff9b:1::/48"

func InLocalNAT64(addr netip.Addr) bool {

	return netip.MustParsePrefix(localNAT64).Contains(addr.WithZone(""))
}

func table() []entry {
	m := netip.MustParsePrefix
	return []entry{
		{m("10.10.34.0/24"), Injected},
		{m("10.0.0.0/8"), Private},
		{m("172.16.0.0/12"), Private},
		{m("192.168.0.0/16"), Private},
		{m("127.0.0.0/8"), Loopback},
		{m("169.254.0.0/16"), LinkLocal},
		{m("100.64.0.0/10"), CGNAT},
		{m("224.0.0.0/4"), Multicast},
		{m("0.0.0.0/8"), Reserved},
		{m("192.0.0.0/24"), Reserved},
		{m("192.0.2.0/24"), Reserved},

		{m("192.88.99.0/24"), Reserved},
		{m("198.18.0.0/15"), Reserved},
		{m("198.51.100.0/24"), Reserved},
		{m("203.0.113.0/24"), Reserved},
		{m("240.0.0.0/4"), Reserved},

		{m("::1/128"), Loopback},
		{m("::/128"), Reserved},
		{m("fe80::/10"), LinkLocal},
		{m("fc00::/7"), Private},

		{m("fec0::/10"), Private},
		{m("ff00::/8"), Multicast},
		{m("2001:db8::/32"), Reserved},
		{m("100::/64"), Reserved},

		{m(localNAT64), Reserved},
	}
}

func ClassOf(addr netip.Addr) Class {
	if addr.Zone() != "" {
		if c := ClassOf(addr.WithZone("")); c != Public {
			return c
		}
		return Reserved
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return Reserved
	}
	for _, e := range table() {
		if e.p.Contains(addr) {
			return e.c
		}
	}
	for _, v4 := range embeddedV4(addr) {
		if c := ClassOf(v4); c != Public {
			return c
		}
	}
	return Public
}

func embeddedV4(addr netip.Addr) []netip.Addr {
	if !addr.Is6() {
		return nil
	}
	addr = addr.WithZone("")
	b := addr.As16()
	m := netip.MustParsePrefix
	switch {
	case m("64:ff9b::/96").Contains(addr), m("::/96").Contains(addr):
		return []netip.Addr{netip.AddrFrom4([4]byte(b[12:16]))}
	case m("2002::/16").Contains(addr):
		return []netip.Addr{netip.AddrFrom4([4]byte(b[2:6]))}
	case m("2001::/32").Contains(addr):
		return []netip.Addr{
			netip.AddrFrom4([4]byte(b[4:8])),
			netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]}),
		}
	}
	return nil
}

func IsPublic(addr netip.Addr) bool { return ClassOf(addr) == Public }

func RebindPrivate(addr netip.Addr) bool { return ClassOf(addr) != Public }

func EmbeddedV4(addr netip.Addr) []netip.Addr {
	if addr.Is4In6() {
		return []netip.Addr{addr.Unmap()}
	}
	return embeddedV4(addr)
}

func EmbedsIPv4(addr netip.Addr) bool {
	return len(EmbeddedV4(addr)) != 0 || InLocalNAT64(addr)
}
