package image

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/identity"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
	"github.com/Kup1ng/CtrlZ-Shared/zone"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
)

const (
	CurrentLink = "current"

	fileMeta      = "meta"
	fileEndpoints = "endpoints"
	fileClaims    = "claims"
	fileBlobs     = "blobs"
	fileZone      = "zone"

	magicMeta      = "CZIM"
	magicEndpoints = "CZEP"
	magicClaims    = "CZCL"
	magicBlobs     = "CZBL"
	magicZone      = "CZZT"

	FormatVersion = 1

	maxRecord = wire.MaxEntrySize
)

const (
	KindProfile   uint8 = 1
	KindBlockPage uint8 = 2
)

type Meta struct {
	Format    int    `json:"format"`
	Seq       uint64 `json:"seq"`
	Gen       uint32 `json:"gen"`
	EntryHash string `json:"entry_hash"`
	Endpoints int    `json:"endpoints"`
	Claims    int    `json:"claims"`
	Blobs     int    `json:"blobs"`
	HasZone   bool   `json:"has_zone"`

	Tag string `json:"tag"`

	Free        bool   `json:"free"`
	FreeEnabled bool   `json:"free_enabled"`
	FreeQPS     uint32 `json:"free_qps"`
	FreeVersion uint64 `json:"free_version"`
}

type Input struct {
	Seq        uint64
	Head       [32]byte
	Endpoints  map[[16]byte]*policyv1.EndpointRecord
	Claims     map[[16]byte]*policyv1.ClaimRecord
	Degraded   map[[16]byte]bool
	Profiles   map[[32]byte]bool
	BlockPages map[[32]byte]bool
	Member     *policyv1.PairTable
	FreeDNS    *policyv1.FreeDns
	Tag        string
}

func DirName(seq uint64, gen uint32) string {
	if gen == 0 {
		return fmt.Sprintf("%020d", seq)
	}
	return fmt.Sprintf("%020d.%d", seq, gen)
}

func ParseDirName(name string) (seq uint64, gen uint32, ok bool) {
	base, g, hasGen := strings.Cut(name, ".")
	if len(base) != 20 {
		return 0, 0, false
	}
	for _, c := range base {
		if c < '0' || c > '9' {
			return 0, 0, false
		}
	}
	fmt.Sscanf(base, "%d", &seq)
	if hasGen {
		var n uint32
		if _, err := fmt.Sscanf(g, "%d", &n); err != nil || fmt.Sprint(n) != g || n == 0 {
			return 0, 0, false
		}
		gen = n
	}
	return seq, gen, true
}

func Build(w *fsx.Writer, imagesDir string, in Input) (name string, err error) {
	gen := nextGen(imagesDir, in.Seq)
	name = DirName(in.Seq, gen)
	final := filepath.Join(imagesDir, name)
	tmp := fsx.TempDir(final)
	if err := os.Mkdir(tmp, 0o750); err != nil {
		return "", err
	}

	if err := os.Chmod(tmp, 0o750|fsx.KeepSetgid(imagesDir)); err != nil {
		os.RemoveAll(tmp)
		return "", err
	}

	defer func() {
		if err != nil && !errors.Is(err, fsx.ErrInjected) {
			os.RemoveAll(tmp)
		}
	}()
	write := func(file string, data []byte) error {
		return w.WriteFile(filepath.Join(tmp, file), data, 0o640)
	}

	ids := sortedIDs(in.Endpoints)
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, uint32(len(ids)))
	for _, id := range ids {
		rec, err := marshal(in.Endpoints[id])
		if err != nil {
			return "", err
		}
		var flags byte
		if in.Degraded[id] {
			flags |= 1
		}
		b = binary.LittleEndian.AppendUint32(b, uint32(len(rec)))
		b = append(b, flags)
		b = append(b, rec...)
	}
	if err := write(fileEndpoints, fsx.Seal(magicEndpoints, b)); err != nil {
		return "", err
	}

	cids := sortedIDs(in.Claims)
	b = binary.LittleEndian.AppendUint32(nil, uint32(len(cids)))
	for _, id := range cids {
		rec, err := marshal(in.Claims[id])
		if err != nil {
			return "", err
		}
		b = binary.LittleEndian.AppendUint32(b, uint32(len(rec)))
		b = append(b, rec...)
	}
	if err := write(fileClaims, fsx.Seal(magicClaims, b)); err != nil {
		return "", err
	}

	type kh struct {
		kind uint8
		h    [32]byte
	}
	var bl []kh
	for h := range in.Profiles {
		bl = append(bl, kh{KindProfile, h})
	}
	for h := range in.BlockPages {
		bl = append(bl, kh{KindBlockPage, h})
	}
	sort.Slice(bl, func(i, j int) bool { return bytes.Compare(bl[i].h[:], bl[j].h[:]) < 0 })
	b = binary.LittleEndian.AppendUint32(nil, uint32(len(bl)))
	for _, x := range bl {
		b = append(b, x.kind)
		b = append(b, x.h[:]...)
	}
	if err := write(fileBlobs, fsx.Seal(magicBlobs, b)); err != nil {
		return "", err
	}

	if in.Member != nil {
		if _, err := BuildZone(in.Member); err != nil {
			return "", fmt.Errorf("image: zone table: %w", err)
		}
		zb, err := marshal(in.Member)
		if err != nil {
			return "", err
		}
		if err := write(fileZone, fsx.Seal(magicZone, zb)); err != nil {
			return "", err
		}
	}

	m := Meta{
		Format: FormatVersion, Seq: in.Seq, Gen: gen, EntryHash: hex.EncodeToString(in.Head[:]),
		Endpoints: len(ids), Claims: len(cids), Blobs: len(bl), HasZone: in.Member != nil, Tag: in.Tag,
	}
	if in.FreeDNS != nil {
		m.Free, m.FreeEnabled, m.FreeQPS, m.FreeVersion = true, in.FreeDNS.Enabled, in.FreeDNS.Qps, in.FreeDNS.Version
	}
	mj, err := json.Marshal(m)
	if err != nil {
		return "", err
	}

	if err := write(fileMeta, fsx.Seal(magicMeta, mj)); err != nil {
		return "", err
	}
	if err := fsx.SyncDir(tmp); err != nil {
		return "", err
	}
	if err := w.RenameDir(tmp, final); err != nil {
		return "", err
	}
	return name, nil
}

func BuildZone(pt *policyv1.PairTable) (t *zone.Table, err error) {
	defer func() {
		if r := recover(); r != nil {
			t, err = nil, errors.New("zone build panicked")
		}
	}()
	in := wire.ZoneInput(pt)

	for i := range in.Nodes {
		in.Nodes[i].Withdrawn = false
	}
	return zone.Build(in)
}

func SetCurrent(w *fsx.Writer, imagesDir, name string) error {
	return w.ReplaceSymlink(filepath.Join(imagesDir, CurrentLink), name)
}

func CurrentName(imagesDir string) (string, error) {
	t, err := os.Readlink(filepath.Join(imagesDir, CurrentLink))
	if err != nil {
		return "", err
	}
	return filepath.Base(t), nil
}

func Images(imagesDir string) ([]string, error) {
	ents, err := os.ReadDir(imagesDir)
	if err != nil {
		return nil, err
	}
	type it struct {
		name string
		seq  uint64
		gen  uint32
	}
	var l []it
	for _, e := range ents {
		if s, g, ok := ParseDirName(e.Name()); ok && e.IsDir() {
			l = append(l, it{e.Name(), s, g})
		}
	}
	sort.Slice(l, func(i, j int) bool {
		if l[i].seq != l[j].seq {
			return l[i].seq < l[j].seq
		}
		return l[i].gen < l[j].gen
	})
	out := make([]string, len(l))
	for i := range l {
		out[i] = l[i].name
	}
	return out, nil
}

func Prune(imagesDir string, keep ...string) error {
	names, err := Images(imagesDir)
	if err != nil {
		return err
	}
	k := map[string]bool{}
	for _, n := range keep {
		k[n] = true
	}
	for _, n := range names {
		if !k[n] {
			if err := os.RemoveAll(filepath.Join(imagesDir, n)); err != nil {
				return err
			}
		}
	}
	return nil
}

func nextGen(imagesDir string, seq uint64) uint32 {
	names, _ := Images(imagesDir)
	var next uint32
	found := false
	for _, n := range names {
		if s, g, ok := ParseDirName(n); ok && s == seq {
			found = true
			if g+1 > next {
				next = g + 1
			}
		}
	}
	if !found {
		return 0
	}
	return next
}

func marshal(m proto.Message) ([]byte, error) {
	return proto.MarshalOptions{Deterministic: true}.Marshal(m)
}

func sortedIDs[V any](m map[[16]byte]V) [][16]byte {
	ids := make([][16]byte, 0, len(m))
	for k := range m {
		ids = append(ids, k)
	}
	sort.Slice(ids, func(i, j int) bool { return bytes.Compare(ids[i][:], ids[j][:]) < 0 })
	return ids
}

type Endpoint struct {
	Record *policyv1.EndpointRecord

	Degraded bool
}

type Claim struct {
	ID         [16]byte
	EndpointID [16]byte
	Prefix     netip.Prefix
}

type Image struct {
	meta     Meta
	dir      string
	root     string
	byRID    map[[16]byte]*Endpoint
	byID     map[[16]byte]*Endpoint
	claims   []Claim
	profiles map[[32]byte]bool
	pages    map[[32]byte]bool
	member   *policyv1.PairTable
	zone     *zone.Table
}

func Open(dir string) (*Image, error) {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	read := func(file, magic string) ([]byte, error) {
		raw, err := os.ReadFile(filepath.Join(real, file))
		if err != nil {
			return nil, err
		}
		body, err := fsx.Unseal(magic, raw)
		if err != nil {
			return nil, fmt.Errorf("image: %s: %w", file, err)
		}
		return body, nil
	}
	mb, err := read(fileMeta, magicMeta)
	if err != nil {
		return nil, err
	}
	im := &Image{dir: real, root: filepath.Dir(filepath.Dir(real)),
		byRID: map[[16]byte]*Endpoint{}, byID: map[[16]byte]*Endpoint{}, profiles: map[[32]byte]bool{}, pages: map[[32]byte]bool{}}
	if err := json.Unmarshal(mb, &im.meta); err != nil {
		return nil, fmt.Errorf("image: meta: %w", err)
	}
	if im.meta.Format != FormatVersion {
		return nil, fmt.Errorf("image: format %d, want %d", im.meta.Format, FormatVersion)
	}

	eb, err := read(fileEndpoints, magicEndpoints)
	if err != nil {
		return nil, err
	}
	d := &frames{b: eb}
	n := d.count()
	ambiguous := map[[16]byte]struct{}{}
	for i := 0; i < n && d.err == nil; i++ {
		rec := d.frame(true)
		if d.err != nil {
			break
		}
		ep := &policyv1.EndpointRecord{}
		if err := proto.Unmarshal(rec.body, ep); err != nil || len(ep.EndpointId) != 16 || len(ep.RidHash) != 16 {
			return nil, errors.New("image: endpoint record")
		}
		e := &Endpoint{Record: ep, Degraded: rec.flags&1 != 0}
		im.byID[[16]byte(ep.EndpointId)] = e
		rh := [16]byte(ep.RidHash)
		if _, dup := ambiguous[rh]; dup {
			continue
		}
		if _, dup := im.byRID[rh]; dup {

			delete(im.byRID, rh)
			ambiguous[rh] = struct{}{}
			continue
		}
		im.byRID[rh] = e
	}
	if err := d.done(n, im.meta.Endpoints); err != nil {
		return nil, fmt.Errorf("image: endpoints: %w", err)
	}

	cb, err := read(fileClaims, magicClaims)
	if err != nil {
		return nil, err
	}
	d = &frames{b: cb}
	n = d.count()
	for i := 0; i < n && d.err == nil; i++ {
		rec := d.frame(false)
		if d.err != nil {
			break
		}
		c := &policyv1.ClaimRecord{}
		if err := proto.Unmarshal(rec.body, c); err != nil || len(c.ClaimId) != 16 || len(c.EndpointId) != 16 {
			return nil, errors.New("image: claim record")
		}
		p, err := prefixOf(c.Prefix)
		if err != nil {
			return nil, err
		}
		im.claims = append(im.claims, Claim{ID: [16]byte(c.ClaimId), EndpointID: [16]byte(c.EndpointId), Prefix: p})
	}
	if err := d.done(n, im.meta.Claims); err != nil {
		return nil, fmt.Errorf("image: claims: %w", err)
	}

	bb, err := read(fileBlobs, magicBlobs)
	if err != nil {
		return nil, err
	}
	if len(bb) < 4 || int(binary.LittleEndian.Uint32(bb)) != im.meta.Blobs || len(bb) != 4+33*im.meta.Blobs {
		return nil, errors.New("image: blobs list")
	}
	for i := 0; i < im.meta.Blobs; i++ {
		o := 4 + 33*i
		h := [32]byte(bb[o+1 : o+33])
		switch bb[o] {
		case KindProfile:
			im.profiles[h] = true
		case KindBlockPage:
			im.pages[h] = true
		default:
			return nil, errors.New("image: blob kind")
		}
	}

	if im.meta.HasZone {
		zb, err := read(fileZone, magicZone)
		if err != nil {
			return nil, err
		}
		pt := &policyv1.PairTable{}
		if err := proto.Unmarshal(zb, pt); err != nil {
			return nil, errors.New("image: zone table")
		}
		t, err := BuildZone(pt)
		if err != nil {
			return nil, fmt.Errorf("image: zone table: %w", err)
		}
		im.member, im.zone = pt, t
	}
	return im, nil
}

func OpenCurrent(imagesDir string) (*Image, error) {
	var err error
	for i := 0; i < 3; i++ {
		var im *Image
		im, err = Open(filepath.Join(imagesDir, CurrentLink))
		if err == nil || !errors.Is(err, fs.ErrNotExist) {
			return im, err
		}
	}
	return nil, err
}

type frame struct {
	flags byte
	body  []byte
}

type frames struct {
	b   []byte
	err error
	n   int
}

func (f *frames) count() int {
	if len(f.b) < 4 {
		f.err = errors.New("short")
		return 0
	}
	n := int(binary.LittleEndian.Uint32(f.b))
	f.b = f.b[4:]
	if n < 0 || n*4 > len(f.b) {
		f.err = errors.New("count")
		return 0
	}
	return n
}

func (f *frames) frame(flag bool) frame {
	if f.err != nil {
		return frame{}
	}
	hdr := 4
	if flag {
		hdr = 5
	}
	if len(f.b) < hdr {
		f.err = errors.New("short")
		return frame{}
	}
	l := int(binary.LittleEndian.Uint32(f.b))
	if l < 0 || l > maxRecord || hdr+l > len(f.b) {
		f.err = errors.New("record length")
		return frame{}
	}
	var out frame
	if flag {
		out.flags = f.b[4]
	}
	out.body = f.b[hdr : hdr+l]
	f.b = f.b[hdr+l:]
	f.n++
	return out
}

func (f *frames) done(n, want int) error {
	if f.err != nil {
		return f.err
	}
	if len(f.b) != 0 || n != want || f.n != n {
		return errors.New("count differs from meta")
	}
	return nil
}

func prefixOf(p *commonv1.Prefix) (netip.Prefix, error) {
	a, ok := netip.AddrFromSlice(p.GetAddr())
	if !ok {
		return netip.Prefix{}, errors.New("image: claim prefix address")
	}
	pf, err := a.Prefix(int(p.GetBits()))
	if err != nil || pf.Addr() != a {
		return netip.Prefix{}, errors.New("image: claim prefix")
	}
	return pf, nil
}

func (im *Image) Meta() Meta { return im.meta }

func (im *Image) Dir() string { return im.dir }

func (im *Image) Seq() uint64 { return im.meta.Seq }

func (im *Image) ByRIDHash(h [16]byte) (*Endpoint, bool) {
	e, ok := im.byRID[h]
	return e, ok
}

func (im *Image) ByResolverID(rid string) (*Endpoint, bool) {
	return im.ByRIDHash(identity.RIDHash(rid))
}

func RIDCollisions(eps map[[16]byte]*policyv1.EndpointRecord) [][16]byte {
	by := make(map[[16]byte][][16]byte, len(eps))
	for id, ep := range eps {
		if ep == nil || len(ep.RidHash) != 16 {
			continue
		}
		rh := [16]byte(ep.RidHash)
		by[rh] = append(by[rh], id)
	}
	var out [][16]byte
	for _, ids := range by {
		if len(ids) > 1 {
			out = append(out, ids...)
		}
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i][:], out[j][:]) < 0 })
	return out
}

func (im *Image) ByEndpointID(id [16]byte) (*Endpoint, bool) {
	e, ok := im.byID[id]
	return e, ok
}

func (im *Image) Blobs() [][32]byte {
	out := make([][32]byte, 0, len(im.profiles)+len(im.pages))
	for h := range im.profiles {
		out = append(out, h)
	}
	for h := range im.pages {
		out = append(out, h)
	}
	return out
}

func (im *Image) EndpointCount() int { return len(im.byID) }

func (im *Image) Claims() []Claim { return im.claims }

func (im *Image) ProfilePath(h [32]byte) (string, bool) {
	if !im.profiles[h] {
		return "", false
	}
	return filepath.Join(im.root, "blobs", hex.EncodeToString(h[:])), true
}

func (im *Image) BlockPagePath(h [32]byte) (string, bool) {
	if !im.pages[h] {
		return "", false
	}
	return filepath.Join(im.root, "blobs", hex.EncodeToString(h[:])), true
}

func (im *Image) PairTable() *policyv1.PairTable { return im.member }

func (im *Image) Zone() *zone.Table { return im.zone }

func (im *Image) FreeDNS() (enabled bool, qps uint32, version uint64, ok bool) {
	return im.meta.FreeEnabled, im.meta.FreeQPS, im.meta.FreeVersion, im.meta.Free
}

func Digest(dir string) ([32]byte, error) {
	h := sha256.New()
	for _, f := range []string{fileMeta, fileEndpoints, fileClaims, fileBlobs, fileZone} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return [32]byte{}, err
		}
		h.Write([]byte(f))
		h.Write(b)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}
