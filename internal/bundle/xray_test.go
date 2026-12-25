package bundle

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

func xrayInputs(t *testing.T) XrayOptions {
	t.Helper()
	d := t.TempDir()
	write(t, filepath.Join(d, "xray"), "XRAY-BINARY")
	write(t, filepath.Join(d, "LICENSE"), "MPL-2.0")
	write(t, filepath.Join(d, "NOTICE"), "source: https://example.invalid")
	return XrayOptions{Out: filepath.Join(d, "out"), Version: 3, MinVersion: 2, CreatedAt: 100, ExpiresAt: 4102444800,
		Tag: "v26.11.9", Xray: filepath.Join(d, "xray"), Licence: filepath.Join(d, "LICENSE"), Notice: filepath.Join(d, "NOTICE")}
}

// The builder writes the binary under bin/xray with its hash and size, signs the release tag, and
// leaves the signature to the offline signer.
func TestBuildXrayListsTheBinaryAndTheTag(t *testing.T) {
	o := xrayInputs(t)
	m, err := BuildXray(o)
	if err != nil {
		t.Fatal(err)
	}
	if m.Kind != signv1.Kind_KIND_XRAY || m.Tag != "v26.11.9" || m.Version != 3 || m.MinVersion != 2 {
		t.Fatalf("manifest %v", m)
	}
	want := sha256.Sum256([]byte("XRAY-BINARY"))
	var found bool
	for _, f := range m.Files {
		if f.Path == XrayBinary {
			found = true
			if string(f.Sha256) != string(want[:]) || f.Size != uint64(len("XRAY-BINARY")) {
				t.Fatalf("entry %v", f)
			}
		}
	}
	if !found || len(m.Files) != 3 {
		t.Fatalf("files %v", m.Files)
	}
	e, err := ReadEnvelope(UnsignedPath(o.Out))
	if err != nil {
		t.Fatal(err)
	}
	if e.PayloadType != manifest.ManifestPayloadType(signv1.Kind_KIND_XRAY) || len(e.Signatures) != 0 {
		t.Fatalf("envelope %q with %d signatures", e.PayloadType, len(e.Signatures))
	}
	if _, err := os.Stat(filepath.Join(o.Out, ManifestFile)); err == nil {
		t.Fatal("the builder wrote a signed manifest")
	}
	if b, err := os.ReadFile(filepath.Join(o.Out, "bin", "xray")); err != nil || string(b) != "XRAY-BINARY" {
		t.Fatalf("bin/xray: %v", err)
	}
}

// A bundle no node would accept is never built: no tag, a tag that is not a release, a version
// that is not above its floor, an empty binary, a link in place of the binary, and an output
// that exists. A refusal leaves no directory behind.
func TestBuildXrayRefusesWhatANodeWouldRefuse(t *testing.T) {
	cases := map[string]func(t *testing.T, o *XrayOptions, d string){
		"no tag":          func(t *testing.T, o *XrayOptions, _ string) { o.Tag = "" },
		"tag with a path": func(t *testing.T, o *XrayOptions, _ string) { o.Tag = "v26.11.9/../x" },
		"tag of no shape": func(t *testing.T, o *XrayOptions, _ string) { o.Tag = "26.11.9" },
		// Shaped as a schema tag but wider than the three digits a part that the node takes.
		"tag the node refuses": func(t *testing.T, o *XrayOptions, _ string) { o.Tag = "v2026.1.1" },
		"no licence":           func(t *testing.T, o *XrayOptions, _ string) { o.Licence = "" },
		"no notice":            func(t *testing.T, o *XrayOptions, _ string) { o.Notice = "" },
		"binary over the cap": func(t *testing.T, o *XrayOptions, d string) {
			// A sparse file: only its size is over the cap, and the builder must say so before it
			// reads it.
			f, err := os.OpenFile(o.Xray, os.O_WRONLY|os.O_TRUNC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := f.Truncate(MaxXrayBinary + 1); err != nil {
				t.Fatal(err)
			}
		},
		"no version":     func(t *testing.T, o *XrayOptions, _ string) { o.Version = 0 },
		"floor above":    func(t *testing.T, o *XrayOptions, _ string) { o.MinVersion = 9 },
		"empty binary":   func(t *testing.T, o *XrayOptions, d string) { write(t, filepath.Join(d, "xray"), "") },
		"missing binary": func(t *testing.T, o *XrayOptions, d string) { o.Xray = filepath.Join(d, "none") },
		"link as binary": func(t *testing.T, o *XrayOptions, d string) {
			if err := os.Symlink(filepath.Join(d, "LICENSE"), filepath.Join(d, "ln")); err != nil {
				t.Skip("no symlinks here") // ends only this case: each runs as its own subtest
			}
			o.Xray = filepath.Join(d, "ln")
		},
		"existing output": func(t *testing.T, o *XrayOptions, _ string) {
			if err := os.MkdirAll(o.Out, 0o755); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			o := xrayInputs(t)
			change(t, &o, filepath.Dir(o.Xray))
			if _, err := BuildXray(o); err == nil {
				t.Fatal("a bundle was built")
			}
			if name != "existing output" {
				if _, err := os.Lstat(o.Out); err == nil {
					t.Error("the output directory was left behind")
				}
			}
		})
	}
}

// The cap is judged on the size, before a byte is read: a file at the cap reads, one byte over does
// not. A small cap stands in for MaxXrayBinary so the test allocates nothing large.
func TestReadRegularMaxIsInclusive(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	write(t, p, "12345")
	if b, err := readRegularMax(p, 5); err != nil || len(b) != 5 {
		t.Fatalf("a file at the cap must read: %v", err)
	}
	if _, err := readRegularMax(p, 4); err == nil {
		t.Fatal("a file over the cap was read")
	}
}
