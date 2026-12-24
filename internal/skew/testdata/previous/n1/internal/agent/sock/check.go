package sock

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
)

type field struct {
	name string
	set  bool
	chk  func() error
}

func one(typ string, fields ...field) error {
	var found *field
	n := 0
	for i := range fields {
		if fields[i].set {
			n++
			found = &fields[i]
		}
	}
	if typ == "" {
		return errors.New("sock: frame without a type")
	}
	if n != 1 || found.name != typ {
		return fmt.Errorf("sock: type %q does not match the fields set", clip(typ))
	}
	return found.chk()
}

func clip(s string) string {
	if len(s) > 24 {
		return s[:24]
	}
	return s
}

func lenIs(name string, b []byte, ns ...int) error {
	for _, n := range ns {
		if len(b) == n {
			return nil
		}
	}
	return fmt.Errorf("sock: %s has the wrong length", name)
}

func lenMax(name string, n, max int) error {
	if n > max {
		return fmt.Errorf("sock: %s over its cap", name)
	}
	return nil
}

func ipPort(name, s string) error {

	if a, err := netip.ParseAddrPort(s); err != nil || a.Addr().Zone() != "" {
		return fmt.Errorf("sock: %s is not ip:port", name)
	}
	return nil
}

var hostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$`)

func hostOrIP(name, s string) error {
	if s == "" || len(s) > 253 {
		return fmt.Errorf("sock: %s is empty or too long", name)
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return fmt.Errorf("sock: %s carries an IPv6 zone", name)
		}
		return nil
	}
	if !hostRE.MatchString(s) {
		return fmt.Errorf("sock: %s is not a host name", name)
	}
	return nil
}

func srcIP(name string, b []byte) error { return lenIs(name, b, 4, 16) }

var reasonRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

func reasonName(name, s string) error {
	if !reasonRE.MatchString(s) {
		return fmt.Errorf("sock: %s is not a counter name", name)
	}
	return nil
}

func ipOnly(name, s string) error {
	if a, err := netip.ParseAddr(s); err != nil || a.Zone() != "" {
		return fmt.Errorf("sock: %s is not an IP address", name)
	}
	return nil
}

func wireName(b []byte) error {
	if len(b) < 2 || len(b) > MaxNameWire {
		return errors.New("sock: lookup name has the wrong length")
	}
	i := 0
	for {
		if i >= len(b) {
			return errors.New("sock: lookup name is not rooted")
		}
		l := int(b[i])
		if l == 0 {
			if i != len(b)-1 || i == 0 {
				return errors.New("sock: lookup name has bytes after its root or no label")
			}
			return nil
		}
		if l > 63 || i+1+l >= len(b) {
			return errors.New("sock: lookup name has a bad label")
		}
		for _, c := range b[i+1 : i+1+l] {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return errors.New("sock: lookup name has a byte outside its form")
			}
		}
		i += 1 + l
	}
}
