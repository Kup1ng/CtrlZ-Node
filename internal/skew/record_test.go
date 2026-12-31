package skew

// The recorder. It needs this repository's history, so it runs on a developer's host and never in
// CI:
//
//	CTRLZ_SKEW_RECORD=<commit of N-1> GOMAXPROCS=4 go test -count=1 -run '^$' ./internal/skew
//
// It takes the commit with git archive into a temporary directory, adds record_node_test.go to
// its internal/agent, runs that one test there (so every file of the record is written by N-1's
// code), and copies the source of N-1's readers beside the result.
//
// Record again when the release the real nodes run changes: after an upgrade of both nodes, N-1
// is the commit of the bundle they were upgraded to.

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"go/format"
	"go/parser"
	"go/printer"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if commit := os.Getenv("CTRLZ_SKEW_RECORD"); commit != "" {
		if err := record(commit); err != nil {
			fmt.Fprintln(os.Stderr, "record:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const repo = "../.."

func git(args ...string) ([]byte, error) {
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, errOut.String())
	}
	return out, nil
}

func checkout(commit, dir string) error {
	raw, err := git("archive", "--format=tar", commit)
	if err != nil {
		return err
	}
	r := tar.NewReader(bytes.NewReader(raw))
	for {
		h, err := r.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg || !filepath.IsLocal(filepath.FromSlash(h.Name)) {
			continue
		}
		p := filepath.Join(dir, filepath.FromSlash(h.Name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			return err
		}
		b, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		if err := os.WriteFile(p, b, 0o640); err != nil {
			return err
		}
	}
}

// edit replaces old, which must be in the file exactly once: a checkout in which it is not is one
// this recorder does not know, and a silent miss would record something else.
func edit(path, old, new string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if n := bytes.Count(b, []byte(old)); n != 1 {
		return fmt.Errorf("%s: the text to change is there %d times", path, n)
	}
	return os.WriteFile(path, bytes.Replace(b, []byte(old), []byte(new), 1), 0o640)
}

// shim lets N-1 run on a Windows host. Each change is about how the host treats a socket or a
// symbolic link; none changes what any file of the node holds.
func shim(dir string) ([]string, error) {
	if runtime.GOOS != "windows" {
		return nil, nil
	}
	at := func(p string) string { return filepath.Join(dir, filepath.FromSlash(p)) }
	changes := []struct{ path, old, new, why string }{
		{"internal/agent/boot_test.go", "t.Skip(\"the image swap is a symlink rename, which is Linux\")", "_ = runtime.GOOS",
			"the boot rig's skip on Windows is left out"},
		{"internal/agent/sock/server.go", "\"os/user\"", "\"os/user\"\n\t\"runtime\"", "import for the next change"},
		{"internal/agent/sock/server.go", "err := os.Chmod(cfg.Path, cfg.Mode); err != nil {",
			"err := os.Chmod(cfg.Path, cfg.Mode); runtime.GOOS != \"windows\" && err != nil {", "a unix socket takes no mode on Windows"},
		{"internal/agent/sock/p6_catalog.go", "!path.IsAbs(p) || path.Clean(p) != p", "(runtime.GOOS != \"windows\" && (!path.IsAbs(p) || path.Clean(p) != p))",
			"a Windows path is not slash separated"},
		{"internal/agent/sock/p6_catalog.go", "\t\"path\"\n", "\t\"path\"\n\t\"runtime\"\n", "import for the change above"},
		{"internal/store/fsx/fsx.go", "if err := os.Rename(tmp, link); err != nil {",
			"if runtime.GOOS == \"windows\" {\n\t\t_ = os.Remove(link)\n\t}\n\tif err := os.Rename(tmp, link); err != nil {",
			"Windows cannot rename over a directory link"},
	}
	var said []string
	for _, c := range changes {
		if err := edit(at(c.path), c.old, c.new); err != nil {
			return nil, err
		}
		said = append(said, c.path+": "+c.why)
	}
	return said, nil
}

func copyFile(from, to string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o750); err != nil {
		return err
	}
	return os.WriteFile(to, b, 0o640)
}

// copySkew gives the checkout this package, without its tests.
func copySkew(dir string) error {
	ents, err := os.ReadDir(".")
	if err != nil {
		return err
	}
	for _, e := range ents {
		n := e.Name()
		if strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
			if err := copyFile(n, filepath.Join(dir, "internal", "skew", n)); err != nil {
				return err
			}
		}
	}
	return copyFile("testdata/recorder/reader/main.go", filepath.Join(dir, "cmd", "reader", "main.go"))
}

func goCmd(dir string, env []string, args ...string) ([]byte, error) {
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=readonly"), env...)
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s: %w\n%s\n%s", strings.Join(args, " "), err, out, errOut.String())
	}
	return out, nil
}

// bare drops the comments of a Go file but for the directives the build reads: the record holds
// what N-1's readers do, and its comments are in history.
func bare(path string) ([]byte, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	keep := f.Comments[:0]
	for _, g := range f.Comments {
		list := g.List[:0]
		for _, c := range g.List {
			if strings.HasPrefix(c.Text, "//go:") {
				list = append(list, c)
			}
		}
		if len(list) > 0 {
			g.List = list
			keep = append(keep, g)
		}
	}
	f.Comments = keep
	var b bytes.Buffer
	if err := printer.Fprint(&b, fset, f); err != nil {
		return nil, err
	}
	return format.Source(b.Bytes())
}

// readerSource copies the files the reader is built from, for Linux (CI) and Windows (a developer
// host), into to.
func readerSource(dir, to string) error {
	files := map[string]bool{"go.mod": true, "go.sum": true, "shared/go.mod": true, "shared/go.sum": true}
	for _, goos := range []string{"linux", "windows"} {
		out, err := goCmd(dir, []string{"GOOS=" + goos, "GOARCH=amd64", "CGO_ENABLED=0"}, "list", "-deps", "-f",
			`{{if .Module}}{{if eq .Module.Path "github.com/Kup1ng/CtrlZ-Node" "github.com/Kup1ng/CtrlZ-Shared"}}{{$d := .Dir}}{{range .GoFiles}}{{$d}}|{{.}}{{"\n"}}{{end}}{{range .EmbedFiles}}{{$d}}|{{.}}{{"\n"}}{{end}}{{end}}{{end}}`,
			"./cmd/reader")
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(out), "\n") {
			d, name, ok := strings.Cut(strings.TrimSpace(line), "|")
			if !ok {
				continue
			}
			abs, err := filepath.EvalSymlinks(dir)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(abs, filepath.Join(d, name))
			if err != nil || !filepath.IsLocal(rel) {
				return fmt.Errorf("a source file outside the checkout: %s %s", d, name)
			}
			files[filepath.ToSlash(rel)] = true
		}
	}
	for rel := range files {
		from, dst := filepath.Join(dir, filepath.FromSlash(rel)), filepath.Join(to, filepath.FromSlash(rel))
		if !strings.HasSuffix(rel, ".go") {
			if err := copyFile(from, dst); err != nil {
				return err
			}
			continue
		}
		b, err := bare(from)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(dst, b, 0o640); err != nil {
			return err
		}
	}
	return nil
}

// entries reads what the writer of the record left in out.
func entries(out string) ([]Entry, error) {
	key, err := NodeKeyPEM()
	if err != nil {
		return nil, err
	}
	var es []Entry
	sawKey := false
	for _, top := range []string{NodeRoot, "etc"} {
		err := filepath.WalkDir(filepath.Join(out, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(out, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				kids, err := os.ReadDir(p)
				if err != nil {
					return err
				}
				if len(kids) == 0 {
					es = append(es, Entry{Path: rel + "/"})
				}
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			switch {
			case rel == NodeKeyPath:
				// Left out of the record and derived again: it must be what N-1 wrote.
				if !bytes.Equal(b, key) {
					return fmt.Errorf("N-1 did not write the derived node key as this release encodes it")
				}
				sawKey = true
			case strings.HasSuffix(rel, ".skewlink"):
				es = append(es, Entry{Path: strings.TrimSuffix(rel, ".skewlink"), Link: string(b)})
			default:
				es = append(es, Entry{Path: rel, Data: b})
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if !sawKey {
		return nil, fmt.Errorf("N-1 wrote no node key")
	}
	return es, nil
}

func record(commit string) error {
	full, err := git("rev-parse", "--verify", commit+"^{commit}")
	if err != nil {
		return err
	}
	commit = strings.TrimSpace(string(full))
	// A short directory at the root of the drive on Windows: the path of a unix socket is short
	// there, and the temporary directory of a user is not.
	base := ""
	if runtime.GOOS == "windows" {
		base = os.Getenv("SystemDrive") + `\`
	}
	tmp, err := os.MkdirTemp(base, "czskew")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	src, out := filepath.Join(tmp, "src"), filepath.Join(tmp, "out")
	if err := checkout(commit, src); err != nil {
		return err
	}
	if err := copySkew(src); err != nil {
		return err
	}
	previous := filepath.Join("testdata", "previous")
	fresh := filepath.Join(tmp, "previous")
	// The source is taken before the host's shims, so the record holds N-1 as it is.
	if err := readerSource(src, filepath.Join(fresh, ReaderSource)); err != nil {
		return err
	}
	shims, err := shim(src)
	if err != nil {
		return err
	}
	if err := copyFile("testdata/recorder/record_node_test.go", filepath.Join(src, "internal", "agent", "zz_skew_record_test.go")); err != nil {
		return err
	}
	for _, d := range []string{out, filepath.Join(out, "etc")} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
	}
	env := []string{"CTRLZ_SKEW_OUT=" + out, "CTRLZ_SKEW_RECORD=", "TMP=" + tmp, "TEMP=" + tmp, "TMPDIR=" + tmp, "GOTMPDIR=" + tmp, "GOMAXPROCS=4"}
	log, err := goCmd(src, env, "test", "-p", "4", "-count=1", "-v", "-run", "^TestZZSkewRecord$", "./internal/agent")
	if err != nil {
		return err
	}
	if !bytes.Contains(log, []byte("--- PASS: TestZZSkewRecord")) {
		return fmt.Errorf("the writer of the record did not run:\n%s", log)
	}

	es, err := entries(out)
	if err != nil {
		return err
	}
	rb, err := os.ReadFile(filepath.Join(out, "result.json"))
	if err != nil {
		return err
	}
	var res struct {
		Answers map[string]string `json:"answers"`
		Node    Facts             `json:"node"`
		Pool    []byte            `json:"zone_ca"`
	}
	if err := json.Unmarshal(rb, &res); err != nil {
		return err
	}
	es = append(es, Entry{Path: ZoneCAPath, Data: res.Pool})
	structs, err := Structs(src)
	if err != nil {
		return err
	}
	shared, err := os.ReadFile(filepath.Join(src, "shared", "VERSION"))
	if err != nil {
		return err
	}
	meta, err := json.MarshalIndent(Meta{Commit: commit, Shared: strings.TrimSpace(string(shared)),
		RecordedAt: time.Now().UTC().Format("2006-01-02"), Shims: shims, Answers: res.Answers, Node: res.Node, Structs: structs}, "", "  ")
	if err != nil {
		return err
	}

	if err := os.RemoveAll(previous); err != nil {
		return err
	}
	if err := os.MkdirAll(previous, 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(previous, MetaFile), append(meta, '\n'), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(previous, RecordFile), Pack(es), 0o644); err != nil {
		return err
	}
	var copied []string
	err = filepath.WalkDir(filepath.Join(fresh, ReaderSource), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(fresh, p)
		if err != nil {
			return err
		}
		copied = append(copied, rel)
		return copyFile(p, filepath.Join(previous, rel))
	})
	sort.Strings(copied)
	fmt.Fprintf(os.Stderr, "record: %s, %d state entries, %d source files\n", commit[:12], len(es), len(copied))
	return err
}
