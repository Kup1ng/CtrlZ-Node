package policy

import (
	"encoding/binary"
	"net/netip"
)

const (
	paramIPv4Hint = 4
	paramIPv6Hint = 6
)

func svcHints(rdata []byte) []netip.Addr {
	if len(rdata) < 3 {
		return nil
	}
	i := 2
nameLoop:
	for {
		if i >= len(rdata) {
			return nil
		}
		l := int(rdata[i])
		switch {
		case l == 0:
			i++
			break nameLoop
		case l&0xC0 == 0xC0:

			if i+2 > len(rdata) {
				return nil
			}
			i += 2
			break nameLoop
		case l&0xC0 != 0:

			return nil
		}
		i++
		if i+l > len(rdata) {
			return nil
		}
		i += l
	}
	var out []netip.Addr
	for i+4 <= len(rdata) {
		param := binary.BigEndian.Uint16(rdata[i:])
		n := int(binary.BigEndian.Uint16(rdata[i+2:]))
		i += 4
		if i+n > len(rdata) {
			return out
		}
		v := rdata[i : i+n]
		i += n
		switch {
		case param == paramIPv4Hint && n%4 == 0:
			for ; len(v) >= 4; v = v[4:] {
				out = append(out, netip.AddrFrom4([4]byte(v)))
			}
		case param == paramIPv6Hint && n%16 == 0:
			for ; len(v) >= 16; v = v[16:] {
				out = append(out, netip.AddrFrom16([16]byte(v)))
			}
		}
	}
	return out
}
