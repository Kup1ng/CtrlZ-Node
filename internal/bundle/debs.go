package bundle

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/Kup1ng/CtrlZ-Shared/rootzone"
)

// The check of `dns-root-data` (p6-ops 7.3, 8.1, 15). The trust anchor of the local root zone
// and of Unbound's own validation is the file this package ships, so a bundle whose copy lost the
// current key (tag 38696) would leave a node that cannot validate the root, or that trusts a key
// no longer in use. The builder refuses to make that bundle. The root-owned install refuses it
// again in `apply-debs.sh`, with the same file and the same tag, because nothing the builder
// checked is trusted by the node (R16).

// CurrentRootKeyTag is the key tag of the root KSK that signs the zone today (KSK-2024).
const CurrentRootKeyTag = 38696

// rootDSPath is where the package keeps the root's DS records, as the names of its data archive spell it.
const rootDSPath = "usr/share/dns/root.ds"

// Bounds. A .deb of the bundle is at most the file cap; its data archive is read through a
// decompressor that may not expand past maxDataBytes, so a crafted package cannot make the builder
// allocate without limit.
const (
	maxDataBytes = 1 << 30
	maxAnchor    = 64 << 10
)

// CheckRootData opens the .deb at path and fails unless it holds usr/share/dns/root.ds with the
// DS of tag CurrentRootKeyTag. Call it for every file of a bundle whose control field `Package` is
// `dns-root-data`; DebPackage tells which.
func CheckRootData(path string) error {
	ds, err := readDebFile(path, rootDSPath)
	if err != nil {
		return fmt.Errorf("bundle: %s: %w", path, err)
	}
	anchors, err := rootzone.ParseAnchors(ds)
	if err != nil {
		return fmt.Errorf("bundle: %s: root.ds: %w", path, err)
	}
	if !rootzone.HasTag(anchors, CurrentRootKeyTag) {
		return fmt.Errorf("bundle: %s: root.ds has no anchor of tag %d", path, CurrentRootKeyTag)
	}
	return nil
}

// DebPackage returns the Package field of the control file of the .deb at path.
func DebPackage(path string) (string, error) {
	var pkg string
	err := scanDebMember(path, "control.tar", func(r io.Reader) error {
		tr := tar.NewReader(r)
		for {
			h, err := tr.Next()
			if err != nil {
				return errors.New("no control file")
			}
			if strings.TrimPrefix(h.Name, "./") != "control" {
				continue
			}
			b, err := io.ReadAll(io.LimitReader(tr, maxAnchor))
			if err != nil {
				return err
			}
			for _, l := range strings.Split(string(b), "\n") {
				if v, ok := strings.CutPrefix(l, "Package:"); ok {
					pkg = strings.TrimSpace(v)
					return nil
				}
			}
			return errors.New("the control file has no Package")
		}
	})
	if err != nil {
		return "", fmt.Errorf("bundle: %s: %w", path, err)
	}
	return pkg, nil
}

// readDebFile returns the regular file name of the data archive, read whole (at most maxAnchor).
func readDebFile(path, name string) ([]byte, error) {
	var out []byte
	err := scanDebMember(path, "data.tar", func(r io.Reader) error {
		tr := tar.NewReader(r)
		for {
			h, err := tr.Next()
			if err != nil {
				return fmt.Errorf("the package holds no %s", name)
			}
			if strings.TrimPrefix(h.Name, "./") != name {
				continue
			}
			// A link is not the file: a package that points root.ds at another path is refused,
			// not followed.
			if h.Typeflag != tar.TypeReg {
				return fmt.Errorf("%s is not a regular file", name)
			}
			if h.Size > maxAnchor {
				return fmt.Errorf("%s is over %d bytes", name, maxAnchor)
			}
			out, err = io.ReadAll(io.LimitReader(tr, maxAnchor))
			return err
		}
	})
	return out, err
}

// scanDebMember finds the member of the ar archive of a .deb whose name starts with prefix
// ("data.tar" or "control.tar") and hands fn its decompressed bytes as a stream that ends at the
// cap, so nothing is held whole. The ar format is read by hand: a member name is 16 bytes, its
// size 10 decimal digits, and members are padded to even offsets.
func scanDebMember(path, prefix string, fn func(io.Reader) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxDebBytes {
		return errors.New("not a regular .deb within the size cap")
	}
	magic := make([]byte, 8)
	if _, err := io.ReadFull(f, magic); err != nil || string(magic) != "!<arch>\n" {
		return errors.New("not an ar archive")
	}
	for {
		hdr := make([]byte, 60)
		if _, err := io.ReadFull(f, hdr); err != nil {
			return fmt.Errorf("the package has no %s member", prefix)
		}
		if hdr[58] != '`' || hdr[59] != '\n' {
			return errors.New("a bad ar header")
		}
		name := strings.TrimRight(strings.TrimSpace(string(hdr[:16])), "/")
		size, err := strconv.ParseInt(strings.TrimSpace(string(hdr[48:58])), 10, 64)
		pos, serr := f.Seek(0, io.SeekCurrent)
		if err != nil || serr != nil || size < 0 || size > fi.Size()-pos {
			// Also a member that runs past the end of the file: a cut package is not read as if it
			// were whole.
			return errors.New("a bad ar member size")
		}
		if strings.HasPrefix(name, prefix) {
			r := io.LimitReader(f, size)
			var d io.Reader
			switch strings.TrimPrefix(name, prefix) {
			case "":
				d = r
			case ".gz":
				zr, err := gzip.NewReader(r)
				if err != nil {
					return err
				}
				defer zr.Close()
				d = zr
			case ".xz":
				xr, err := xz.NewReader(r)
				if err != nil {
					return err
				}
				d = xr
			case ".zst":
				zr, err := zstd.NewReader(r, zstd.WithDecoderMaxMemory(maxDataBytes))
				if err != nil {
					return err
				}
				defer zr.Close()
				d = zr
			default:
				return fmt.Errorf("the %s member has a compression this check does not read", prefix)
			}
			return fn(io.LimitReader(d, maxDataBytes))
		}
		skip := size + size%2
		if _, err := f.Seek(skip, io.SeekCurrent); err != nil {
			return err
		}
	}
}

// maxDebBytes is the cap on one package: the file cap of a bundle.
const maxDebBytes = 1 << 30
