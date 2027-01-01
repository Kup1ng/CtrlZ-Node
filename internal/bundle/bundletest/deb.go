// Package bundletest builds the small .deb files the bundle tests need.
package bundletest

import (
	"archive/tar"
	"bytes"
	"fmt"
)

// Deb returns a .deb with the given Package field and data files (path without a leading
// "./"). Its control and data archives are plain tar, which the ar container allows by name
// (control.tar, data.tar), so a test needs no compressor.
func Deb(pkg string, files map[string]string) []byte {
	ctl := TarOf(map[string]string{"control": "Package: " + pkg + "\nVersion: 1\nArchitecture: all\n"})
	return DebRaw("control.tar", ctl, "data.tar", TarOf(files))
}

// DebRaw writes an ar archive of a debian-binary member and the two named members; a test of a
// compressed member gives the name with its suffix and the compressed bytes.
func DebRaw(ctlName string, ctl []byte, dataName string, data []byte) []byte {
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	member := func(name string, body []byte) {
		fmt.Fprintf(&b, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", name+"/", 0, 0, 0, "100644", len(body))
		b.Write(body)
		if len(body)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	member("debian-binary", []byte("2.0\n"))
	member(ctlName, ctl)
	member(dataName, data)
	return b.Bytes()
}

// TarOf is a plain tar of the files, each a regular file named ./path.
func TarOf(files map[string]string) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for name, body := range files {
		_ = tw.WriteHeader(&tar.Header{Name: "./" + name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	return b.Bytes()
}
