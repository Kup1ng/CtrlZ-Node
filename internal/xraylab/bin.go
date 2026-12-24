//go:build ctrlz_xraylab

package xraylab

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// EnvBin names the Xray binary under test. The Panel's corpus test reads the same variable.
const EnvBin = "CTRLZ_XRAY_BIN"

// Release is the tag of the pinned release (.github/ci/xray-check.sh holds the pin and the hash). The lab
// installs the binary under this tag, and a second or third "release" is a copy or a wrapper of it.
const Release = "v26.11.9"

// Binary returns the absolute path of the binary of CTRLZ_XRAY_BIN, or skips the test when it is unset. A
// variable that names something else than a working Xray fails the test instead of skipping it: a lab that
// silently runs nothing is the worst outcome, and the job turns a skip into a failure as well.
func Binary(t testing.TB) string {
	t.Helper()
	bin := os.Getenv(EnvBin)
	if bin == "" {
		t.Skipf("%s names no Xray binary: this test runs only in the xray-lab job", EnvBin)
	}
	// The variable is the only program this package ever starts besides the shell wrappers it writes itself,
	// so a name that is not xray (a container runtime set by mistake) stops here.
	if base := strings.ToLower(filepath.Base(bin)); base != "xray" {
		t.Fatalf("%s must name the xray binary, not %q", EnvBin, filepath.Base(bin))
	}
	abs, err := filepath.Abs(bin)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(abs); err != nil || !st.Mode().IsRegular() {
		t.Fatalf("%s does not name a regular file", EnvBin)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, abs, "version")
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("the binary of %s does not run: %v: %s", EnvBin, err, strings.TrimSpace(out.String()))
	}
	first, _, _ := strings.Cut(out.String(), "\n")
	if !strings.HasPrefix(first, "Xray ") {
		t.Fatalf("the binary of %s does not say it is Xray: %q", EnvBin, first)
	}
	// Release names the allow list the manager is given and the directory the binary is installed under, so a
	// binary of another release would be judged by the wrong table. The scripts hold the same pin: a bump
	// that misses this constant stops here and not in a confusing refusal later.
	if want := strings.TrimPrefix(Release, "v"); !strings.Contains(first, " "+want+" ") && !strings.HasSuffix(first, " "+want) {
		t.Fatalf("the binary of %s is not the pinned release %s: %q", EnvBin, Release, first)
	}
	t.Logf("xray lab binary: %s", first)
	return abs
}

// copyFile installs a file with the given mode. The binary is copied and not linked: a release directory
// owns its binary, and /proc/<pid>/exe then tells which release a process runs.
func copyFile(dst, src string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
