package names

import (
	"errors"
	"iter"
)

const (
	MaxWire = 255

	MaxLabel = 63

	MaxLabels = 127
)

var (
	ErrEmpty       = errors.New("names: empty input")
	ErrTruncated   = errors.New("names: message truncated")
	ErrLabelType   = errors.New("names: reserved label type")
	ErrLabelLen    = errors.New("names: label longer than 63 bytes")
	ErrNameLen     = errors.New("names: name longer than 255 bytes")
	ErrPointerLoop = errors.New("names: compression pointer loop")
	ErrNotRooted   = errors.New("names: wire name does not end in the root byte")
	ErrTrailing    = errors.New("names: bytes after the root label")
)

type Name struct {
	wire [MaxWire]byte
	n    uint8
	nl   uint8
	off  [MaxLabels]uint8
}

func Root() Name {
	var n Name
	n.n = 1
	return n
}

func (n *Name) Wire() []byte { return n.wire[:n.n] }

func (n *Name) Len() int { return int(n.n) }

func (n *Name) Labels() int { return int(n.nl) }

func (n *Name) IsRoot() bool { return n.nl == 0 }

func (n *Name) Label(i int) []byte {
	o := int(n.off[i])
	l := int(n.wire[o])
	return n.wire[o+1 : o+1+l]
}

func (n *Name) SuffixWire(k int) []byte {
	if k >= int(n.nl) {
		return n.wire[:n.n]
	}
	if k <= 0 {
		return n.wire[n.n-1 : n.n]
	}
	return n.wire[n.off[int(n.nl)-k]:n.n]
}

func (n *Name) Equal(o *Name) bool {
	return n.n == o.n && string(n.wire[:n.n]) == string(o.wire[:o.n])
}

func fold(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func FromCanonicalWire(w []byte) (Name, error) {
	var n Name
	if len(w) == 0 {
		return n, ErrEmpty
	}
	if len(w) > MaxWire {
		return n, ErrNameLen
	}
	i := 0
	for {
		if i >= len(w) {
			return Name{}, ErrNotRooted
		}
		l := int(w[i])
		if l == 0 {
			i++
			break
		}
		if l&0xC0 != 0 {
			return Name{}, ErrLabelType
		}
		if l > MaxLabel {
			return Name{}, ErrLabelLen
		}
		if i+1+l > len(w) {
			return Name{}, ErrTruncated
		}
		if int(n.nl) >= MaxLabels {
			return Name{}, ErrNameLen
		}
		n.off[n.nl] = uint8(i)
		n.nl++
		n.wire[i] = byte(l)
		for j := 0; j < l; j++ {
			n.wire[i+1+j] = fold(w[i+1+j])
		}
		i += 1 + l
	}
	if i != len(w) {
		return Name{}, ErrTrailing
	}
	n.n = uint8(i)
	return n, nil
}

func FromWire(msg []byte, off int) (Name, int, error) {
	var n Name
	if off < 0 || off >= len(msg) {
		return n, 0, ErrTruncated
	}
	pos := off
	next := -1
	total := 0
	jumps := 0
	for {
		if pos >= len(msg) {
			return Name{}, 0, ErrTruncated
		}
		l := int(msg[pos])
		switch l & 0xC0 {
		case 0x00:
			if l == 0 {
				if total+1 > MaxWire {
					return Name{}, 0, ErrNameLen
				}
				n.wire[total] = 0
				total++
				n.n = uint8(total)
				if next < 0 {
					next = pos + 1
				}
				return n, next, nil
			}
			if l > MaxLabel {
				return Name{}, 0, ErrLabelLen
			}
			if pos+1+l > len(msg) {
				return Name{}, 0, ErrTruncated
			}

			if total+1+l+1 > MaxWire {
				return Name{}, 0, ErrNameLen
			}
			if int(n.nl) >= MaxLabels {
				return Name{}, 0, ErrNameLen
			}
			n.off[n.nl] = uint8(total)
			n.nl++
			n.wire[total] = byte(l)
			for j := 0; j < l; j++ {
				n.wire[total+1+j] = fold(msg[pos+1+j])
			}
			total += 1 + l
			pos += 1 + l
		case 0xC0:
			if pos+1 >= len(msg) {
				return Name{}, 0, ErrTruncated
			}
			target := (l&0x3F)<<8 | int(msg[pos+1])
			if next < 0 {
				next = pos + 2
			}
			if target >= pos {
				return Name{}, 0, ErrPointerLoop
			}
			jumps++
			if jumps > MaxLabels {
				return Name{}, 0, ErrPointerLoop
			}
			pos = target
		default:

			return Name{}, 0, ErrLabelType
		}
	}
}

func (n *Name) String() string {
	if n.nl == 0 {
		return "."
	}
	out := make([]byte, 0, int(n.n)+8)
	for i := 0; i < int(n.nl); i++ {
		if i > 0 {
			out = append(out, '.')
		}
		for _, b := range n.Label(i) {
			switch {
			case b >= 'a' && b <= 'z', b >= '0' && b <= '9', b == '_', b == '-':
				out = append(out, b)
			case b == '.':
				out = append(out, '\\', '.')
			default:
				out = append(out, '\\', '0'+b/100, '0'+(b/10)%10, '0'+b%10)
			}
		}
	}
	return string(out)
}

func (n *Name) Suffixes(maxDepth int) iter.Seq2[int, int] {
	return func(yield func(int, int) bool) {
		start := int(n.nl)
		if maxDepth < start {
			start = maxDepth
		}
		for k := start; k >= 1; k-- {
			if !yield(int(n.off[int(n.nl)-k]), k) {
				return
			}
		}
	}
}
