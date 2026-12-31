package names

import (
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
)

var (
	ErrIPLiteral = errors.New("names: IP literal is not a domain name")
	ErrBadByte   = errors.New("names: byte outside [a-z0-9_-] in label")
	ErrEmptyLbl  = errors.New("names: empty label")
	ErrInputLen  = errors.New("names: input longer than MaxUserInput bytes")
	ErrNumeric   = errors.New("names: the last label is a number, which resolvers read as an IPv4 address")
)

const MaxUserInput = 1024

func userProfile() *idna.Profile {
	return idna.New(
		idna.MapForLookup(),

		idna.CheckHyphens(false),
		idna.Transitional(false),
		idna.BidiRule(),
		idna.StrictDomainName(false),
	)
}

func ParseUser(s string) (Name, error) { return parseUser(s, true) }

func ParseUserPart(s string) (Name, error) { return parseUser(s, false) }

func parseUser(s string, whole bool) (Name, error) {
	s = strings.Trim(s, " ")
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return Name{}, ErrEmpty
	}

	if strings.HasSuffix(s, ".") {
		return Name{}, ErrEmptyLbl
	}
	if len(s) > MaxUserInput {
		return Name{}, ErrInputLen
	}
	if isIPLiteral(s) {
		return Name{}, ErrIPLiteral
	}
	a, err := userProfile().ToASCII(s)
	if err != nil {
		return Name{}, err
	}

	a = strings.TrimSuffix(a, ".")
	if a == "" {
		return Name{}, ErrEmpty
	}
	if isIPLiteral(a) {
		return Name{}, ErrIPLiteral
	}
	labels := strings.Split(a, ".")

	if whole && numericLabel(labels[len(labels)-1]) {
		return Name{}, ErrNumeric
	}
	var w [MaxWire]byte
	total := 0
	for _, l := range labels {
		if l == "" {
			return Name{}, ErrEmptyLbl
		}
		if len(l) > MaxLabel {
			return Name{}, ErrLabelLen
		}
		if total+1+len(l)+1 > MaxWire {
			return Name{}, ErrNameLen
		}
		w[total] = byte(len(l))
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
				return Name{}, ErrBadByte
			}
			w[total+1+i] = c
		}
		total += 1 + len(l)
	}
	w[total] = 0
	total++
	return FromCanonicalWire(w[:total])
}

func numericLabel(l string) bool {
	if l == "" {
		return false
	}
	if len(l) >= 2 && l[0] == '0' && (l[1] == 'x' || l[1] == 'X') {
		for i := 2; i < len(l); i++ {
			c := l[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(l); i++ {
		if l[i] < '0' || l[i] > '9' {
			return false
		}
	}
	return true
}

func isIPLiteral(s string) bool {
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		return true
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	return false
}

func FromString(s string) (Name, error) {
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return Root(), nil
	}
	var w [MaxWire]byte
	total := 0
	for _, l := range strings.Split(s, ".") {
		if l == "" {
			return Name{}, ErrEmptyLbl
		}
		if len(l) > MaxLabel {
			return Name{}, ErrLabelLen
		}
		if total+1+len(l)+1 > MaxWire {
			return Name{}, ErrNameLen
		}
		w[total] = byte(len(l))
		copy(w[total+1:], l)
		total += 1 + len(l)
	}
	w[total] = 0
	total++
	return FromCanonicalWire(w[:total])
}

func MustString(s string) Name {
	n, err := FromString(s)
	if err != nil {
		panic("names.MustString(" + s + "): " + err.Error())
	}
	return n
}
