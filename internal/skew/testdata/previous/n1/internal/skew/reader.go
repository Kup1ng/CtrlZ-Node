package skew

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

const Previous = "../skew/testdata/previous"

func BuildReader(tb testing.TB, previous string) string {
	tb.Helper()
	dir := tb.TempDir()
	src := filepath.Join(previous, ReaderSource)
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		to := filepath.Join(dir, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o750)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if runtime.GOOS == "windows" {
			b = devShim(filepath.ToSlash(rel), b)
		}
		return os.WriteFile(to, b, 0o640)
	})
	if err != nil {
		tb.Fatalf("skew: copy the recorded source: %v", err)
	}
	bin := filepath.Join(dir, "n1reader")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-p", "4", "-trimpath", "-o", bin, "./cmd/reader")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=readonly")
	if out, err := cmd.CombinedOutput(); err != nil {
		tb.Fatalf("skew: build the reader of N-1: %v\n%s", err, out)
	}
	return bin
}

func devShim(rel string, b []byte) []byte {
	if rel != "internal/store/fsx/fsx.go" {
		return b
	}
	return bytes.Replace(b, []byte("if err := os.Rename(tmp, link); err != nil {"),
		[]byte("_ = os.Remove(link)\n\tif err := os.Rename(tmp, link); err != nil {"), 1)
}

func RunReader(tb testing.TB, bin string, req, res any) {
	tb.Helper()
	in, err := json.Marshal(req)
	if err != nil {
		tb.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin)
	cmd.Stdin = bytes.NewReader(in)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		tb.Fatalf("skew: the reader of N-1: %v\n%s%s", err, out.String(), errOut.String())
	}
	if err := json.Unmarshal(out.Bytes(), res); err != nil {
		tb.Fatalf("skew: the answer of the reader of N-1: %v\n%s", err, errOut.String())
	}
}
