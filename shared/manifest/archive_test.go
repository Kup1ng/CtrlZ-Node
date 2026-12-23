package manifest

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"testing"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"google.golang.org/protobuf/proto"
)

const archNow = int64(1_796_400_000)

type memFiles struct {
	out    map[string]*bytes.Buffer
	order  []string
	failOn string
}

func (m *memFiles) open(path string, size uint64) (io.WriteCloser, error) {
	if m.out == nil {
		m.out = map[string]*bytes.Buffer{}
	}
	b := &bytes.Buffer{}
	m.out[path] = b
	m.order = append(m.order, path)
	return nopCloser{b}, nil
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

// archiveFixture builds a signed geoip bundle with two files.
func archiveFixture(t *testing.T, version uint64, created int64) (*signv1.Root, *signv1.Envelope, *signv1.Manifest, map[string][]byte, []byte) {
	t.Helper()
	k := newKeys(t, 4)
	root := fullRoot(k)
	data := map[string][]byte{"country.mmdb": bytes.Repeat([]byte("c"), 700), "asn.mmdb": []byte("asn")}
	m := &signv1.Manifest{Kind: signv1.Kind_KIND_GEOIP, Version: version, CreatedAt: created, ExpiresAt: far, MinVersion: 1}
	for _, n := range []string{"country.mmdb", "asn.mmdb"} {
		h := sha256.Sum256(data[n])
		m.Files = append(m.Files, &signv1.FileEntry{Path: n, Sha256: h[:], Size: uint64(len(data[n]))})
	}
	typ := ManifestPayloadType(signv1.Kind_KIND_GEOIP)
	env := envelope(k, typ, mustMarshal(t, m), 3)
	var buf bytes.Buffer
	err := WriteArchive(&buf, env, m, func(p string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data[p])), nil })
	if err != nil {
		t.Fatal(err)
	}
	return root, env, m, data, buf.Bytes()
}

func TestArchiveRoundTrip(t *testing.T) {
	root, _, m, data, raw := archiveFixture(t, 202612041200, archNow-3600)
	if len(raw)%512 != 0 {
		t.Fatalf("archive is %d bytes, not whole blocks", len(raw))
	}
	var mf memFiles
	got, err := ReadArchive(bytes.NewReader(raw), root, 0, archNow, func(signv1.Kind) uint64 { return 5 }, mf.open)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(got, m) {
		t.Fatal("the manifest differs")
	}
	if len(mf.order) != 3 || mf.order[0] != ArchiveManifestName || mf.order[1] != "country.mmdb" || mf.order[2] != "asn.mmdb" {
		t.Fatalf("files were opened as %v", mf.order)
	}
	for n, b := range data {
		if !bytes.Equal(mf.out[n].Bytes(), b) {
			t.Fatalf("%s differs", n)
		}
	}
	if _, err := ReadArchive(bytes.NewReader(raw), root, signv1.Kind_KIND_NODE, archNow, holdsNothing, mf.open); !errors.Is(err, ErrKindMismatch) {
		t.Fatalf("a wanted kind that differs: %v", err)
	}
	if _, err := ReadArchive(bytes.NewReader(raw), root, signv1.Kind_KIND_GEOIP, archNow, func(signv1.Kind) uint64 { return 202612041201 }, mf.open); !errors.Is(err, ErrRollback) {
		t.Fatalf("a lower version: %v", err)
	}
}

// failAfter serves n bytes and then fails every read: S3, a reader that fails on the next
// read after the manifest proves that nothing past entry 1 was asked for.
type failAfter struct {
	b []byte
	n int
}

func (f *failAfter) Read(p []byte) (int, error) {
	if f.n >= len(f.b) {
		return 0, errors.New("read past the allowed end")
	}
	k := copy(p, f.b[f.n:])
	f.n += k
	return k, nil
}

func TestReadArchiveReadsNothingPastEntryOneBeforeTheSignature(t *testing.T) {
	root, _, _, _, raw := archiveFixture(t, 202612041200, archNow-3600)
	entry1 := 512 + int(mustOctal(t, raw[124:136]))
	// Break the signature: a wrong root fails VerifyManifest. The reader serves entry 1's header
	// and data and then fails; the error must be the signature's, not the reader's.
	k2 := newKeys(t, 4)
	var mf memFiles
	_, err := ReadArchive(&failAfter{b: raw[:entry1]}, fullRoot(k2), 0, archNow, holdsNothing, mf.open)
	if err == nil || err.Error() == "read past the allowed end" || len(mf.order) != 0 {
		t.Fatalf("err %v, opened %v", err, mf.order)
	}
	if !errors.Is(err, ErrThreshold) && !errors.Is(err, ErrBadRoot) {
		t.Fatalf("want a signature refusal, got %v", err)
	}
	// A rollback and a future version stop at entry 1 too.
	_, err = ReadArchive(&failAfter{b: raw[:entry1]}, root, 0, 2_000_000_000, func(signv1.Kind) uint64 { return 1 << 60 }, mf.open)
	if !errors.Is(err, ErrRollback) || len(mf.order) != 0 {
		t.Fatalf("rollback: %v %v", err, mf.order)
	}
	_, err = ReadArchive(&failAfter{b: raw[:entry1]}, root, 0, 1_000, holdsNothing, mf.open)
	if !errors.Is(err, ErrFuture) || len(mf.order) != 0 {
		t.Fatalf("future: %v %v", err, mf.order)
	}
}

func mustOctal(t *testing.T, f []byte) uint64 {
	t.Helper()
	v, ok := octal(f)
	if !ok {
		t.Fatal("octal field")
	}
	return v
}

func TestArchiveRefusals(t *testing.T) {
	root, _, m, _, raw := archiveFixture(t, 202612041200, archNow-3600)
	now := int64(2_000_000_000)
	// Offsets: entry 1 header+data+pad, then each file.
	e1 := 512 + int(mustOctal(t, raw[124:136]))
	e1 += (512 - e1%512) % 512
	cases := []struct {
		name string
		mut  func([]byte) []byte
		want error
	}{
		{"trailing byte", func(b []byte) []byte { return append(b, 0) }, ErrArchiveTrailing},
		{"third zero block", func(b []byte) []byte { return append(b, make([]byte, 512)...) }, ErrArchiveTrailing},
		{"missing end", func(b []byte) []byte { return b[:len(b)-512] }, ErrBadArchive},
		{"missing file", func(b []byte) []byte { return append(b[:e1+512+1024], make([]byte, 1024)...) }, ErrArchiveMissing},
		{"flipped data", func(b []byte) []byte { b[e1+512] ^= 1; return b }, ErrHashMismatch},
		{"pax header", func(b []byte) []byte { b[e1+156] = 'x'; fixSum(b[e1:]); return b }, ErrBadArchive},
		{"symlink", func(b []byte) []byte { b[e1+156] = '2'; fixSum(b[e1:]); return b }, ErrNotRegular},
		{"directory", func(b []byte) []byte { b[e1+156] = '5'; fixSum(b[e1:]); return b }, ErrNotRegular},
		{"gnu magic", func(b []byte) []byte { copy(b[e1+257:], "ustar  "); fixSum(b[e1:]); return b }, ErrBadArchive},
		{"bad checksum", func(b []byte) []byte { b[e1+300] = 1; return b }, ErrBadArchive},
		{"other name", func(b []byte) []byte { copy(b[e1:], "other.mmdb"); fixSum(b[e1:]); return b }, ErrNotListed},
		{"size differs", func(b []byte) []byte { copy(b[e1+124:], "00000000010\x00"); fixSum(b[e1:]); return b }, ErrSizeMismatch},
		{"swapped order", func(b []byte) []byte {
			// The second file's entry (header, one data block) and the first (header, two blocks) swap.
			first, second := b[e1:e1+512+1024], b[e1+512+1024:e1+512+1024+1024]
			out := append([]byte{}, b[:e1]...)
			out = append(out, second...)
			out = append(out, first...)
			return append(out, b[e1+512+1024+1024:]...)
		}, ErrArchiveOrder},
		{"padding not zero", func(b []byte) []byte { b[e1+512+700] = 1; return b }, ErrBadArchive},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var mf memFiles
			_, err := ReadArchive(bytes.NewReader(c.mut(append([]byte{}, raw...))), root, 0, now, holdsNothing, mf.open)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	_ = m
}

func fixSum(h []byte) {
	var b [512]byte
	copy(b[:], h)
	copy(h[148:], []byte("0000000\x00")[:0])
	s := checksum(&b)
	copy(h[148:], []byte(fmt.Sprintf("%06o\x00 ", s)))
}

func TestFutureRule(t *testing.T) {
	now := int64(1_796_000_000) // 2026-11-30 about
	vn := VersionNumber(now + FutureSlack)
	ok := &signv1.Manifest{Version: vn, CreatedAt: now + FutureSlack}
	if err := CheckManifestFresh(ok, now, 0); err != nil {
		t.Fatalf("the bound itself passes: %v", err)
	}
	for name, m := range map[string]*signv1.Manifest{
		"version above": {Version: vn + 1},
		"created above": {Version: 1, CreatedAt: now + FutureSlack + 1},
	} {
		if err := CheckManifestFresh(m, now, 0); !errors.Is(err, ErrFuture) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := VersionNumber(archNow); got != 202612041600 {
		t.Errorf("VersionNumber %d", got)
	}
	// A highest-plus-1 version that is no minute (it ends in 60) is only a number.
	if err := CheckManifestFresh(&signv1.Manifest{Version: 202611302360}, now, 0); err != nil {
		t.Errorf("a number that is no time but is under the bound: %v", err)
	}
}

func TestCheckNodeFiles(t *testing.T) {
	mk := func(k signv1.Kind, names ...string) *signv1.Manifest {
		m := &signv1.Manifest{Kind: k}
		for _, n := range names {
			m.Files = append(m.Files, &signv1.FileEntry{Path: n})
		}
		return m
	}
	for _, c := range []struct {
		m    *signv1.Manifest
		want error
	}{
		{mk(signv1.Kind_KIND_DNSROOT, "root.zone"), nil},
		{mk(signv1.Kind_KIND_DNSROOT, "root.zone", "extra"), ErrNotListed},
		{mk(signv1.Kind_KIND_DNSROOT, "Root.zone"), ErrNotListed},
		{mk(signv1.Kind_KIND_DNSROOT), ErrBadManifest},
		{mk(signv1.Kind_KIND_GEOIP, "country.mmdb", "asn.mmdb"), nil},
		{mk(signv1.Kind_KIND_GEOIP, "country.mmdb"), nil},
		{mk(signv1.Kind_KIND_GEOIP, "country.mmdb", "../asn.mmdb"), ErrNotListed},
		{mk(signv1.Kind_KIND_NODE, "ctrlz-node"), nil},
		{mk(signv1.Kind_KIND_SERVICES, "services.bin"), ErrNodeKind},
		{mk(signv1.Kind_KIND_FILTERS, "f"), ErrNodeKind},
		{mk(signv1.Kind_KIND_UNSPECIFIED), ErrNodeKind},
	} {
		if err := CheckNodeFiles(c.m); !errors.Is(err, c.want) {
			t.Errorf("%v %v: %v, want %v", c.m.Kind, c.m.Files, err, c.want)
		}
	}
}

func TestWriteArchiveRefusals(t *testing.T) {
	_, env, m, data, _ := archiveFixture(t, 1, 1)
	open := func(p string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data[p])), nil }
	short := func(p string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data[p][:1])), nil }
	if err := WriteArchive(io.Discard, env, m, short); !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("short file: %v", err)
	}
	m2 := proto.Clone(m).(*signv1.Manifest)
	m2.Files[0].Path = "Manifest.JSON"
	if err := WriteArchive(io.Discard, env, m2, open); !errors.Is(err, ErrBadManifest) {
		t.Fatalf("a file named like entry 1: %v", err)
	}
	m3 := proto.Clone(m).(*signv1.Manifest)
	m3.Files[1].Sha256[0] ^= 1
	if err := WriteArchive(io.Discard, env, m3, open); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("hash: %v", err)
	}
}

func TestLongPathsSplitIntoThePrefix(t *testing.T) {
	long := ""
	for len(long) < 200 {
		long += "dir0123456789/"
	}
	long += "file.bin"
	hdr, err := ustarHeader(long, 3)
	if err != nil {
		t.Fatal(err)
	}
	ar := &archiveReader{r: bytes.NewReader(hdr[:])}
	name, _, size, _, err := ar.header()
	if err != nil || name != long || size != 3 {
		t.Fatalf("%q %d %v", name, size, err)
	}
	if _, err := ustarHeader(string(bytes.Repeat([]byte("a"), 120)), 1); err == nil {
		t.Fatal("a 120-byte name with no slash cannot be written")
	}
}

// holdsNothing is the explicit form of "this caller holds no version of any kind".
func holdsNothing(signv1.Kind) uint64 { return 0 }

// TestReadArchiveNeedsHighest: a nil highest would turn the rollback check off with no error, so it is refused before a byte is read (SH14-r1-5).
func TestReadArchiveNeedsHighest(t *testing.T) {
	root, _, _, _, raw := archiveFixture(t, 202612041200, archNow-3600)
	var mf memFiles
	if _, err := ReadArchive(bytes.NewReader(raw), root, 0, archNow, nil, mf.open); !errors.Is(err, ErrBadArchive) || len(mf.order) != 0 {
		t.Fatalf("nil highest: %v, opened %v", err, mf.order)
	}
}
