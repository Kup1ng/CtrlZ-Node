package manifest

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"strconv"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// The bundle file (p6-ops 4.3). One uncompressed POSIX USTAR archive: entry 1 is
// manifest.json, the signed Envelope as protojson; the files of the manifest follow,
// each once, in manifest order; two zero blocks end it and nothing follows them.
//
// The reader is written by hand and not on archive/tar on purpose. archive/tar quietly
// accepts PAX and GNU extensions, sparse files and a long tail of header shapes, and
// every one of those is a way for a file to arrive under a name the manifest does not
// list. A format of 512-byte blocks with seven checks is shorter to audit than the
// settings that would make the library refuse them, and it lets ReadArchive promise
// that it reads no byte past entry 1 before the signature has passed.

const (
	// ArchiveManifestName is entry 1 of every bundle file, and so a name no manifest may list.
	ArchiveManifestName = "manifest.json"
	// MaxArchiveManifest caps entry 1: a 4 MiB payload (MaxEnvelope) in base64 inside protojson.
	MaxArchiveManifest = 6 << 20

	tarBlock = 512
)

var (
	// ErrBadArchive is a malformed header, a truncated file or a field the format does not allow.
	ErrBadArchive = errors.New("manifest: malformed bundle archive")
	// ErrArchiveOrder is an entry that is listed, but not the one that is next.
	ErrArchiveOrder = errors.New("manifest: bundle file out of manifest order")
	// ErrArchiveMissing is an end of archive before the last listed file.
	ErrArchiveMissing = errors.New("manifest: bundle archive misses a listed file")
	// ErrArchiveTrailing is anything after the last listed file but the two zero blocks.
	ErrArchiveTrailing = errors.New("manifest: bytes after the last file of the bundle archive")
	// ErrHashMismatch is a file whose SHA-256 differs from its manifest entry.
	ErrHashMismatch = errors.New("manifest: file hash differs from the manifest")
	// ErrFuture is a manifest made after the next day (CheckManifestFresh).
	ErrFuture = errors.New("manifest: created or versioned in the future")
	// ErrNodeKind is a kind that a node never fetches (CheckNodeFiles).
	ErrNodeKind = errors.New("manifest: a node does not fetch this kind")
)

// Offsets of a USTAR header.
const (
	offName     = 0   // 100
	offSize     = 124 // 12
	offChksum   = 148 // 8
	offTypeflag = 156
	offLinkname = 157 // 100
	offMagic    = 257 // 6
	offVersion  = 263 // 2
	offPrefix   = 345 // 155
)

// KindOfPayloadType returns the kind whose manifest payload type is t. ReadArchive uses it so
// that the kind is the one the signed type names and not one the caller guessed.
func KindOfPayloadType(t string) (signv1.Kind, bool) {
	for n := range signv1.Kind_name {
		k := signv1.Kind(n)
		if k != signv1.Kind_KIND_UNSPECIFIED && ManifestPayloadType(k) == t {
			return k, true
		}
	}
	return signv1.Kind_KIND_UNSPECIFIED, false
}

// ReadArchive reads a bundle file from r and returns the verified manifest.
//
// Order is the point. Entry 1 is read to its cap; VerifyManifest runs with the kind that
// its payload_type names; CheckManifestFresh runs with the highest version the caller
// holds of that kind (highest is required; one that returns 0 says it holds none); only then is any further byte read. want is the kind the caller
// expects (0 is any). Each later entry passes Index.CheckEntry and is streamed to open
// with a running SHA-256, and a wrong size, hash, order, header type or trailing byte
// ends the read with an error. Entry 1 itself goes to open("manifest.json", size) once the
// signature has passed, so the staging directory holds the signed bytes exactly as the
// maker wrote them.
//
// It opens no file and no socket: open is the caller's. A caller that sees an error
// removes its staging directory, because some files may already be written.
func ReadArchive(r io.Reader, root *signv1.Root, want signv1.Kind, now int64, highest func(signv1.Kind) uint64, open func(path string, size uint64) (io.WriteCloser, error)) (*signv1.Manifest, error) {
	// highest is required: a nil one would switch the rollback check off without a word, and a caller that holds
	// nothing says so with a function that returns 0 (SH14-r1-5).
	if r == nil || root == nil || open == nil || highest == nil {
		return nil, ErrBadArchive
	}
	ar := &archiveReader{r: r}
	name, typ, size, end, err := ar.header()
	if err != nil {
		return nil, err
	}
	if end || name != ArchiveManifestName || typ != '0' {
		return nil, fmt.Errorf("%w: entry 1 is not %s", ErrBadArchive, ArchiveManifestName)
	}
	if size > MaxArchiveManifest {
		return nil, ErrTooLarge
	}
	raw := make([]byte, size)
	if err := ar.full(raw); err != nil {
		return nil, err
	}
	// The padding of entry 1 is read with the next header, not here: until the signature
	// has passed, not one byte beyond the manifest's own is asked of r.
	ar.pad = padOf(size)
	env := &signv1.Envelope{}
	if err := protojson.Unmarshal(raw, env); err != nil {
		return nil, ErrBadManifest
	}
	kind, ok := KindOfPayloadType(env.PayloadType)
	if !ok {
		return nil, ErrPayloadType
	}
	if want != signv1.Kind_KIND_UNSPECIFIED && kind != want {
		return nil, ErrKindMismatch
	}
	m, err := VerifyManifest(env, root, kind, now)
	if err != nil {
		return nil, err
	}
	if err := CheckManifestFresh(m, now, highest(kind)); err != nil {
		return nil, err
	}
	if err := checkNoManifestName(m); err != nil {
		return nil, err
	}
	ix, err := NewIndex(m)
	if err != nil {
		return nil, err
	}
	if err := copyOut(open, ArchiveManifestName, bytes.NewReader(raw), size, nil); err != nil {
		return nil, err
	}
	for _, f := range m.Files {
		name, typ, size, end, err := ar.header()
		if err != nil {
			return nil, err
		}
		if end {
			return nil, fmt.Errorf("%w: %s", ErrArchiveMissing, f.Path)
		}
		mode := fs.FileMode(0o644)
		switch typ {
		case '0':
		case '1', '2', '3', '4', '5', '6':
			// A link, device, directory or fifo, whatever its name and size say.
			return nil, fmt.Errorf("%w: %q", ErrNotRegular, name)
		default:
			// 'x', 'g', 'L', 'K', 'S' and the rest: extension headers and shapes USTAR has not.
			return nil, fmt.Errorf("%w: header type %q", ErrBadArchive, string(typ))
		}
		if err := ix.CheckEntry(name, mode, size); err != nil {
			return nil, err
		}
		if name != f.Path {
			return nil, fmt.Errorf("%w: %q where %q is next", ErrArchiveOrder, name, f.Path)
		}
		h := sha256.New()
		if err := copyOut(open, name, ar, size, h); err != nil {
			return nil, err
		}
		if !bytes.Equal(h.Sum(nil), f.Sha256) {
			return nil, fmt.Errorf("%w: %q", ErrHashMismatch, name)
		}
		ar.pad = padOf(size)
	}
	// Two zero blocks and the end of the stream.
	if _, _, _, end, err := ar.header(); err != nil {
		return nil, err
	} else if !end {
		return nil, ErrArchiveTrailing
	}
	var blk [tarBlock]byte
	if err := ar.full(blk[:]); err != nil || !allZero(blk[:]) {
		return nil, fmt.Errorf("%w: the end needs two zero blocks", ErrBadArchive)
	}
	var one [1]byte
	if n, err := ar.r.Read(one[:]); n != 0 || err != io.EOF {
		// A reader may return (0, nil) once; one more call tells the end from a byte.
		if n == 0 && err == nil {
			n, err = ar.r.Read(one[:])
		}
		if n != 0 || err != io.EOF {
			return nil, ErrArchiveTrailing
		}
	}
	return m, nil
}

// copyOut streams n bytes from src to a file that open names, hashing as it goes. A short
// source is ErrBadArchive. The file is closed in every case, and its close error counts.
func copyOut(open func(string, uint64) (io.WriteCloser, error), name string, src io.Reader, n uint64, h hash.Hash) error {
	w, err := open(name, n)
	if err != nil {
		return err
	}
	var dst io.Writer = w
	if h != nil {
		dst = io.MultiWriter(w, h)
	}
	buf := make([]byte, 32<<10)
	for left := n; left > 0; {
		chunk := buf
		if uint64(len(chunk)) > left {
			chunk = chunk[:left]
		}
		k, rerr := io.ReadFull(src, chunk)
		if k > 0 {
			if _, werr := dst.Write(chunk[:k]); werr != nil {
				_ = w.Close()
				return werr
			}
			left -= uint64(k)
		}
		if rerr != nil && left > 0 {
			_ = w.Close()
			return fmt.Errorf("%w: %q is cut short", ErrBadArchive, name)
		}
	}
	return w.Close()
}

func checkNoManifestName(m *signv1.Manifest) error {
	for _, f := range m.Files {
		if strings.EqualFold(f.Path, ArchiveManifestName) {
			return fmt.Errorf("%w: a file is named %s", ErrBadManifest, ArchiveManifestName)
		}
	}
	return nil
}

func padOf(size uint64) uint64 { return (tarBlock - size%tarBlock) % tarBlock }

type archiveReader struct {
	r   io.Reader
	pad uint64 // zero bytes still owed by the previous entry
}

// Read serves file data; it counts nothing, copyOut bounds it.
func (a *archiveReader) Read(p []byte) (int, error) { return a.r.Read(p) }

func (a *archiveReader) full(p []byte) error {
	if _, err := io.ReadFull(a.r, p); err != nil {
		return fmt.Errorf("%w: truncated", ErrBadArchive)
	}
	return nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// header reads the padding the previous entry owes and then one header block. end is true
// for a zero block (the caller reads the second one).
func (a *archiveReader) header() (name string, typ byte, size uint64, end bool, err error) {
	if a.pad > 0 {
		pad := make([]byte, a.pad)
		if err = a.full(pad); err != nil {
			return
		}
		if !allZero(pad) {
			err = fmt.Errorf("%w: padding is not zero", ErrBadArchive)
			return
		}
		a.pad = 0
	}
	var b [tarBlock]byte
	if err = a.full(b[:]); err != nil {
		return
	}
	if allZero(b[:]) {
		end = true
		return
	}
	sum, ok := octal(b[offChksum : offChksum+8])
	if !ok || sum != checksum(&b) {
		err = fmt.Errorf("%w: header checksum", ErrBadArchive)
		return
	}
	if string(b[offMagic:offMagic+6]) != "ustar\x00" || string(b[offVersion:offVersion+2]) != "00" {
		err = fmt.Errorf("%w: not a POSIX USTAR header", ErrBadArchive)
		return
	}
	typ = b[offTypeflag]
	if typ == '0' && !allZero(b[offLinkname:offLinkname+100]) {
		err = fmt.Errorf("%w: a regular file with a link name", ErrBadArchive)
		return
	}
	size, ok = octal(b[offSize : offSize+12])
	if !ok {
		err = fmt.Errorf("%w: size field", ErrBadArchive)
		return
	}
	n, ok1 := cstr(b[offName : offName+100])
	p, ok2 := cstr(b[offPrefix : offPrefix+155])
	if !ok1 || !ok2 {
		err = fmt.Errorf("%w: name field", ErrBadArchive)
		return
	}
	name = n
	if p != "" {
		name = p + "/" + n
	}
	return
}

// cstr reads a NUL-padded field; a byte after the first NUL is not a name.
func cstr(f []byte) (string, bool) {
	i := bytes.IndexByte(f, 0)
	if i < 0 {
		return string(f), true
	}
	if !allZero(f[i:]) {
		return "", false
	}
	return string(f[:i]), true
}

// octal reads a numeric field: octal digits, then NULs or spaces.
func octal(f []byte) (uint64, bool) {
	s := strings.TrimRight(string(f), "\x00 ")
	if s == "" || len(s) > 12 {
		return 0, false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '7' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 8, 64)
	return v, err == nil
}

// checksum is the sum of the header's bytes with the checksum field taken as spaces.
func checksum(b *[tarBlock]byte) uint64 {
	var s uint64
	for i, c := range b {
		if i >= offChksum && i < offChksum+8 {
			c = ' '
		}
		s += uint64(c)
	}
	return s
}

// WriteArchive writes the bundle file of env and m to w. env must be the signed envelope
// of m; the writer does not hold the root and cannot check that, but it checks
// everything else it can: the manifest's own rules, that no file is named like entry 1,
// that every file opens to exactly the size and SHA-256 the manifest lists, and that
// every path fits a USTAR name. The bytes are the same for the same input: no
// time, owner or mode of any file goes in.
func WriteArchive(w io.Writer, env *signv1.Envelope, m *signv1.Manifest, open func(path string) (io.ReadCloser, error)) error {
	if env == nil || open == nil {
		return ErrBadArchive
	}
	if err := CheckManifest(m); err != nil {
		return err
	}
	if err := checkNoManifestName(m); err != nil {
		return err
	}
	raw, err := protojson.Marshal(env)
	if err != nil {
		return err
	}
	if len(raw) > MaxArchiveManifest {
		return ErrTooLarge
	}
	if err := putEntry(w, ArchiveManifestName, bytes.NewReader(raw), uint64(len(raw)), nil); err != nil {
		return err
	}
	for _, f := range m.Files {
		rc, err := open(f.Path)
		if err != nil {
			return err
		}
		h := sha256.New()
		err = putEntry(w, f.Path, rc, f.Size, h)
		cerr := rc.Close()
		if err != nil {
			return err
		}
		if cerr != nil {
			return cerr
		}
		if !bytes.Equal(h.Sum(nil), f.Sha256) {
			return fmt.Errorf("%w: %q", ErrHashMismatch, f.Path)
		}
	}
	_, err = w.Write(make([]byte, 2*tarBlock))
	return err
}

// putEntry writes one header and exactly size bytes of src, then the padding. A source that
// is shorter or longer than size is an error: the header is already out by then, so the
// caller drops the output.
func putEntry(w io.Writer, name string, src io.Reader, size uint64, h hash.Hash) error {
	hdr, err := ustarHeader(name, size)
	if err != nil {
		return err
	}
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	var dst io.Writer = w
	if h != nil {
		dst = io.MultiWriter(w, h)
	}
	n, err := io.Copy(dst, io.LimitReader(src, int64(size)))
	if err != nil {
		return err
	}
	if uint64(n) != size {
		return fmt.Errorf("%w: %q is shorter than its manifest size", ErrSizeMismatch, name)
	}
	var extra [1]byte
	if k, _ := src.Read(extra[:]); k != 0 {
		return fmt.Errorf("%w: %q is longer than its manifest size", ErrSizeMismatch, name)
	}
	_, err = w.Write(make([]byte, padOf(size)))
	return err
}

// ustarHeader returns a pointer, not the array, so that no result of a function holds a block by value
// (the byvalue lint keeps arrays out of results, and a header holds only a path and a size).
func ustarHeader(path string, size uint64) (b *[tarBlock]byte, err error) {
	b = new([tarBlock]byte)
	name, prefix := path, ""
	if len(path) > 100 {
		// Split at a slash so that the prefix fits 155 bytes and the rest 100.
		cut := -1
		for i := len(path) - 1; i > 0; i-- {
			if path[i] == '/' && i <= 155 && len(path)-i-1 <= 100 {
				cut = i
				break
			}
		}
		if cut < 0 {
			return nil, fmt.Errorf("%w: %q does not fit a USTAR name", ErrBadPath, path)
		}
		prefix, name = path[:cut], path[cut+1:]
	}
	if size > 1<<33-1 {
		return nil, ErrBadArchive
	}
	copy(b[offName:], name)
	copy(b[100:], "0000644\x00") // mode
	copy(b[108:], "0000000\x00") // uid
	copy(b[116:], "0000000\x00") // gid
	copy(b[offSize:], fmt.Sprintf("%011o\x00", size))
	copy(b[136:], "00000000000\x00") // mtime: none, so the bytes are reproducible
	b[offTypeflag] = '0'
	copy(b[offMagic:], "ustar\x00")
	copy(b[offVersion:], "00")
	copy(b[offPrefix:], prefix)
	copy(b[offChksum:], fmt.Sprintf("%06o\x00 ", checksum(b)))
	return b, nil
}
