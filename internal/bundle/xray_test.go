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
	return XrayOptions{Out: filepath.Join(d, "out"), Version: 3, MinVersion: 2, CreatedAt: 100, ExpiresAt: 4102444800,
		Tag: "v26.11.9", Xray: filepath.Join(d, "xray"), Licence: filepath.Join(d, "LICENSE")}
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
	if !found || len(m.Files) != 2 {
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
	for name, change := range map[string]func(o *XrayOptions, d string){
		"no tag":          func(o *XrayOptions, _ string) { o.Tag = "" },
		"tag with a path": func(o *XrayOptions, _ string) { o.Tag = "v26.11.9/../x" },
		"tag of no shape": func(o *XrayOptions, _ string) { o.Tag = "26.11.9" },
		"no version":      func(o *XrayOptions, _ string) { o.Version = 0 },
		"floor above":     func(o *XrayOptions, _ string) { o.MinVersion = 9 },
		"empty binary":    func(o *XrayOptions, d string) { write(t, filepath.Join(d, "xray"), "") },
		"missing binary":  func(o *XrayOptions, d string) { o.Xray = filepath.Join(d, "none") },
		"link as binary": func(o *XrayOptions, d string) {
			if err := os.Symlink(filepath.Join(d, "LICENSE"), filepath.Join(d, "ln")); err != nil {
				t.Skip("no symlinks here")
			}
			o.Xray = filepath.Join(d, "ln")
		},
		"existing output": func(o *XrayOptions, _ string) {
			if err := os.MkdirAll(o.Out, 0o755); err != nil {
				t.Fatal(err)
			}
		},
	} {
		o := xrayInputs(t)
		change(&o, filepath.Dir(o.Xray))
		if _, err := BuildXray(o); err == nil {
			t.Errorf("%s: a bundle was built", name)
			continue
		}
		if name != "existing output" {
			if _, err := os.Lstat(o.Out); err == nil {
				t.Errorf("%s: the output directory was left behind", name)
			}
		}
	}
}
