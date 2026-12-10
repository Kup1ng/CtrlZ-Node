package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/bundle"
	"github.com/Kup1ng/CtrlZ-Node/internal/bundle/bundletest"
)

func fixture(t *testing.T) (out string, args []string) {
	t.Helper()
	d := t.TempDir()
	w := func(p, s string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(d, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w("pkg/install/node.sh", "V='"+bundle.VerifyPlaceholder+"' N='"+bundle.VersionPlaceholder+"'\n")
	w("node", "N")
	w("verify", "V")
	w("debs/a_1_all.deb", string(bundletest.Deb("a", map[string]string{"usr/share/a": "a"})))
	out = filepath.Join(d, "out")
	args = []string{"build", "--out", out, "--version", "2", "--min-version", "1", "--created", "1", "--expires", "4102444800",
		"--packaging", filepath.Join(d, "pkg"), "--node-bin", filepath.Join(d, "node"), "--verify-bin", filepath.Join(d, "verify"), "--debs", filepath.Join(d, "debs")}
	return out, args
}

func TestBuildWritesTheBundleAndTheUnsignedManifest(t *testing.T) {
	out, args := fixture(t)
	if code := run(args); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if _, err := os.Stat(bundle.UnsignedPath(out)); err != nil {
		t.Fatal(err)
	}
	// The signed manifest is the offline signer's; the builder writes none.
	if _, err := os.Stat(filepath.Join(out, bundle.ManifestFile)); err == nil {
		t.Fatal("the builder wrote a signed manifest")
	}
}

func TestBuildNeedsItsInputs(t *testing.T) {
	_, args := fixture(t)
	for i := 1; i < len(args); i += 2 {
		if args[i] == "--tag" || args[i] == "--created" || args[i] == "--expires" || args[i] == "--min-version" || args[i] == "--version" || args[i] == "--out" {
			continue
		}
		cut := append(append([]string{}, args[:i]...), args[i+2:]...)
		if code := run(cut); code != 2 {
			t.Errorf("without %s: exit %d, want 2", args[i], code)
		}
	}
	if run(nil) != 2 || run([]string{"bogus"}) != 2 {
		t.Error("usage errors must exit 2")
	}
}

func TestBuildXrayWritesTheBundleAndTheUnsignedManifest(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "xray"), []byte("X"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"LICENSE", "NOTICE"} {
		if err := os.WriteFile(filepath.Join(d, n), []byte(n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(d, "out")
	args := []string{"build-xray", "--out", out, "--version", "2", "--min-version", "1", "--created", "1", "--expires", "4102444800",
		"--licence", filepath.Join(d, "LICENSE"), "--notice", filepath.Join(d, "NOTICE"),
		"--tag", "v26.11.9", "--xray-bin", filepath.Join(d, "xray")}
	if code := run(args); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if _, err := os.Stat(bundle.UnsignedPath(out)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "bin", "xray")); err != nil {
		t.Fatal(err)
	}
	// The release tag and the binary are what the node is told to trust: neither may be left out,
	// and a tag that is no release is a build failure (1), not a usage error.
	if run(args[:len(args)-4]) != 2 {
		t.Error("a build without its tag and binary must exit 2")
	}
	notRelease := append([]string{}, args...)
	notRelease[2], notRelease[len(notRelease)-3] = filepath.Join(d, "out3"), "latest"
	if run(notRelease) != 1 {
		t.Error("a tag that is no release must fail the build")
	}
	// The MPL-2.0 text and the source notice travel with the binary (7.1): without either, usage.
	if run(append(append([]string{}, args[:11]...), args[15:]...)) != 2 {
		t.Error("a build without its licence and notice must exit 2")
	}
	bad := append(append([]string{}, args...), "--licence", filepath.Join(d, "missing"))
	bad[2] = filepath.Join(d, "out2")
	if run(bad) != 1 {
		t.Error("a missing licence file must fail the build")
	}
}
