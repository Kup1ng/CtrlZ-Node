package locations

import (
	"encoding/binary"
	"sort"
	"strings"

	"github.com/Kup1ng/CtrlZ-Shared/names"
)

type NodeID [16]byte

type Key struct{ Country, City, Label string }

type NodeSet map[NodeID]map[Key]struct{}

type PairRef struct{ A, B NodeID }

func foldCity(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func ident(k Key) Key {
	if k.Country == "" {
		return Key{Label: k.Label}
	}
	return Key{Country: strings.ToUpper(k.Country), City: strings.TrimSpace(k.City)}
}

func fold(k Key) Key {
	k = ident(k)
	k.City = foldCity(k.City)
	return k
}

type spelled map[Key]Key

func (s spelled) add(k Key) {
	f, shown := fold(k), ident(k)
	if old, ok := s[f]; !ok || less(shown, old) {
		s[f] = shown
	}
}

func (s spelled) sorted() []Key {
	out := make([]Key, 0, len(s))
	for _, k := range s {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return less(out[i], out[j]) })
	return out
}

func less(a, b Key) bool {
	if a.Country != b.Country {
		return a.Country < b.Country
	}
	if a.City != b.City {
		return a.City < b.City
	}
	return a.Label < b.Label
}

func spellSet(s map[Key]struct{}) spelled {
	out := make(spelled, len(s))
	for k := range s {
		out.add(k)
	}
	return out
}

func AllowedLocations(pairs []PairRef, global PairRef, nodes NodeSet) []Key {
	if len(pairs) == 0 {
		pairs = []PairRef{global}
	}
	var acc spelled
	for _, p := range pairs {
		a, b := spellSet(nodes[p.A]), spellSet(nodes[p.B])
		both := make(spelled)
		for f, ka := range a {
			if kb, ok := b[f]; ok {
				both[f] = ka
				if less(kb, ka) {
					both[f] = kb
				}
			}
		}
		if acc == nil {
			acc = both
			continue
		}
		for f, k := range acc {
			kb, ok := both[f]
			if !ok {
				delete(acc, f)
			} else if less(kb, k) {
				acc[f] = kb
			}
		}
	}
	return acc.sorted()
}

func EffectiveService(allowed []Key, regions []string) []Key {

	if regions == nil {
		out := append([]Key(nil), allowed...)
		sort.Slice(out, func(i, j int) bool { return less(out[i], out[j]) })
		return out
	}
	out := make([]Key, 0)
	for _, k := range allowed {
		if k.Country == "" {
			continue
		}
		for _, r := range regions {
			cc, city, hasCity := strings.Cut(r, "-")
			if !strings.EqualFold(cc, k.Country) {
				continue
			}
			if hasCity && foldCity(city) != foldCity(k.City) {
				continue
			}
			out = append(out, k)
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return less(out[i], out[j]) })
	return out
}

func EffectiveSelection(sets ...[]Key) []Key {
	if len(sets) == 0 {
		return []Key{}
	}
	acc := make(spelled)
	for _, k := range sets[0] {
		acc.add(k)
	}
	for _, s := range sets[1:] {
		has := make(spelled, len(s))
		for _, k := range s {
			has.add(k)
		}
		for f, k := range acc {
			kh, ok := has[f]
			if !ok {
				delete(acc, f)
			} else if less(kh, k) {
				acc[f] = kh
			}
		}
	}
	return acc.sorted()
}

func BitmapFromBytes(b []byte) []uint64 {
	out := make([]uint64, (len(b)+7)/8)
	for i, v := range b {
		out[i/8] |= uint64(v) << (8 * uint(i%8))
	}
	return out
}

func BitmapHas(bm []uint64, id uint16) bool {
	w := int(id) / 64
	return w < len(bm) && bm[w]&(1<<(uint(id)%64)) != 0
}

func Candidates(set []uint16, pair []uint64, healthy func(uint16) bool) []uint16 {
	out := make([]uint16, 0, len(set))
	for _, id := range set {
		if !BitmapHas(pair, id) || (healthy != nil && !healthy(id)) {
			continue
		}
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	w := 0
	for i, v := range out {
		if i == 0 || v != out[w-1] {
			out[w] = v
			w++
		}
	}
	return out[:w]
}

func RandomPick(candidates []uint16, endpointID [16]byte, qname []byte, now int64) uint16 {
	buf := make([]byte, 0, 16+len(qname)+4)
	buf = append(buf, endpointID[:]...)
	buf = append(buf, qname...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(floorDiv(now, 86400)))
	h := names.Hash64(names.ProfileKey(), buf)
	return candidates[h%uint64(len(candidates))]
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

const (
	PublishPermille = 200
	PublishMinMs    = 10
)

func ShouldPublish(last, now uint32) bool {
	if last == 0 {
		return true
	}
	d := now - last
	if now < last {
		d = last - now
	}
	return d > PublishMinMs && uint64(d)*1000 > uint64(last)*PublishPermille
}
