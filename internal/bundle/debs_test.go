package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/Kup1ng/CtrlZ-Node/internal/bundle/bundletest"
)

// The root.ds of dns-root-data: the previous KSK (20326) and the current one (38696).
const (
	dsOld = ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n"
	dsNew = ". IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16\n"
)

func writeDeb(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func rootDataDeb(ds string) []byte {
	return bundletest.Deb("dns-root-data", map[string]string{"usr/share/dns/root.ds": ds})
}

func TestCheckRootData(t *testing.T) {
	for _, c := range []struct {
		name string
		deb  []byte
		ok   bool
	}{
		{"the current key and the one before", rootDataDeb(dsOld + dsNew), true},
		{"the current key alone", rootDataDeb(dsNew), true},
		{"only the old key: a package that lost the current one", rootDataDeb(dsOld), false},
		{"an empty file", rootDataDeb(""), false},
		{"a SHA-1 digest of the current tag is no usable anchor", rootDataDeb(". IN DS 38696 8 1 0123456789012345678901234567890123456789\n"), false},
		{"no root.ds at all", bundletest.Deb("dns-root-data", map[string]string{"usr/share/dns/root.key": "x"}), false},
		{"not a package", []byte("DEB"), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := CheckRootData(writeDeb(t, "x.deb", c.deb))
			if (err == nil) != c.ok {
				t.Fatalf("err = %v, want ok=%v", err, c.ok)
			}
		})
	}
}

// root.ds as a link is refused, not followed: a package could point it at a file with the tag.
func TestCheckRootDataRefusesALink(t *testing.T) {
	deb := bundletest.DebRaw("control.tar", bundletest.TarOf(map[string]string{"control": "Package: dns-root-data\n"}), "data.tar", linkTar(t))
	if err := CheckRootData(writeDeb(t, "x.deb", deb)); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("err = %v", err)
	}
}

func TestDataArchiveCompressionsAreRead(t *testing.T) {
	data := bundletest.TarOf(map[string]string{"usr/share/dns/root.ds": dsNew})
	ctl := bundletest.TarOf(map[string]string{"control": "Package: dns-root-data\n"})
	for name, comp := range map[string]func([]byte) []byte{
		".gz": func(b []byte) []byte {
			var o bytes.Buffer
			w := gzip.NewWriter(&o)
			_, _ = w.Write(b)
			_ = w.Close()
			return o.Bytes()
		},
		".xz": func(b []byte) []byte {
			var o bytes.Buffer
			w, err := xz.NewWriter(&o)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write(b)
			_ = w.Close()
			return o.Bytes()
		},
		".zst": func(b []byte) []byte {
			var o bytes.Buffer
			w, err := zstd.NewWriter(&o)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write(b)
			_ = w.Close()
			return o.Bytes()
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := writeDeb(t, "x.deb", bundletest.DebRaw("control.tar"+name, comp(ctl), "data.tar"+name, comp(data)))
			if pkg, err := DebPackage(p); err != nil || pkg != "dns-root-data" {
				t.Fatalf("package %q, %v", pkg, err)
			}
			if err := CheckRootData(p); err != nil {
				t.Fatal(err)
			}
		})
	}
	// A compression this check does not know is an error, never a pass.
	p := writeDeb(t, "x.deb", bundletest.DebRaw("control.tar.bz2", ctl, "data.tar.bz2", data))
	if err := CheckRootData(p); err == nil {
		t.Fatal("an unknown compression passed")
	}
}

// A truncated or odd ar archive is an error, not a panic or a pass.
func TestDebReaderRefusesDamage(t *testing.T) {
	good := rootDataDeb(dsNew)
	for name, b := range map[string][]byte{
		"empty":                   {},
		"magic only":              []byte("!<arch>\n"),
		"cut in the data archive": good[:len(good)-700],
		"a bad member size":       bytes.Replace(good, []byte("2.0\n"), []byte("2.0\n"), 1)[:90],
	} {
		t.Run(name, func(t *testing.T) {
			if err := CheckRootData(writeDeb(t, "x.deb", b)); err == nil {
				t.Fatal("passed")
			}
		})
	}
}

// Build refuses a bundle whose dns-root-data lost the current key, and one whose package does not read.
func TestBuildChecksDnsRootData(t *testing.T) {
	for _, c := range []struct {
		name string
		deb  []byte
		ok   bool
	}{
		{"a good dns-root-data", rootDataDeb(dsOld + dsNew), true},
		{"a dns-root-data without tag 38696", rootDataDeb(dsOld), false},
		{"a package that does not read", []byte("DEB"), false},
		{"another package may hold anything", bundletest.Deb("chrony", map[string]string{"usr/share/dns/root.ds": dsOld}), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := inputs(t)
			if err := os.WriteFile(filepath.Join(o.Debs, "y_1_all.deb"), c.deb, 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := Build(o)
			if (err == nil) != c.ok {
				t.Fatalf("err = %v, want ok=%v", err, c.ok)
			}
			if err != nil && strings.Contains(err.Error(), "SECRET") {
				t.Error("the error holds file content")
			}
		})
	}
}

// linkTar is a data archive whose usr/share/dns/root.ds is a symbolic link.
func linkTar(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	if err := tw.WriteHeader(&tar.Header{Name: "./usr/share/dns/root.ds", Typeflag: tar.TypeSymlink, Linkname: "elsewhere", Mode: 0o777}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
