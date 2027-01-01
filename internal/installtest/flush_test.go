package installtest

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The places of apply.sh and apply-debs.sh where a name is later taken as proof that what stands
// under it is whole. A power cut cannot be made in a test, so what is held is the order: the content
// is flushed before the name is given, the name before anything relies on it, and a flush that fails
// ends the run there. `sync`, `mv` and `rm` are shell functions that write down their call; the
// functions under test are cut out of the real script.

// shFunc is the text of one function of a script.
func shFunc(t *testing.T, script, name string) string {
	t.Helper()
	i := strings.Index(script, "\n"+name+"() {\n")
	if i < 0 {
		t.Fatalf("apply.sh has no function %s", name)
	}
	body := script[i+1:]
	j := strings.Index(body, "\n}\n")
	if j < 0 {
		t.Fatalf("the end of %s was not found", name)
	}
	return body[:j+3]
}

func applySh(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "packaging", "install", "apply.sh"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestApplyShFlushesBeforeAName(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on this machine")
	}
	raw := applySh(t)
	// The copy is made and flushed while the node still serves.
	if !strings.Contains(raw, "\nkeep_copy\nquiesce\n") {
		t.Error("caught: keep_copy no longer comes right before quiesce, so a failed flush would stop the node")
	}
	const flushHost = "sync -f /usr/local/bin /usr/local/sbin /etc /var/lib/ctrlz R/upgrade"
	versions := func(files ...string) []string {
		var out []string
		for _, f := range files {
			out = append(out, "sync R/versions/"+f+".new", "mv -f R/versions/"+f+".new R/versions/"+f, "sync R/versions")
		}
		return out
	}
	keepCopy := []string{
		"rm -f R/upgrade/node/9.new/chrony.conf.prev", "sync -f R/upgrade/node/9.new", "mv R/upgrade/node/9.new R/upgrade/node/9",
		"rm -f R/upgrade/node/8/chrony.conf.prev", "sync -f R/upgrade/node",
	}
	apply := append(append([]string{flushHost}, versions("node", "node.running")...), "prune")
	rollback := append(append([]string{flushHost}, versions("node.running")...), "mv R/upgrade/node/8 R/upgrade/node/.8.gone")
	chrony := []string{
		"sync R/chrony/chrony.conf.ctrlz-orig.new", "mv -f R/chrony/chrony.conf.ctrlz-orig.new R/chrony/chrony.conf.ctrlz-orig",
		"sync R/chrony", "put",
	}
	for _, c := range []struct {
		name, run string
		want      []string
		// gone and there are paths below the root that must not, or must, exist afterwards when a
		// flush failed.
		gone, there []string
	}{
		{name: "keep_copy", run: "keep_copy", want: keepCopy, gone: []string{"upgrade/node/9", "upgrade/node/9.new"}},
		{name: "apply_version", run: "apply_version", want: apply, gone: []string{"versions/node"}},
		{name: "apply_rollback_version", run: "apply_rollback_version", want: rollback, gone: []string{"versions/node.running", "upgrade/node/.8.gone"}, there: []string{"upgrade/node/8"}},
		{name: "put_chrony_conf", run: "put_chrony_conf", want: chrony, gone: []string{"chrony/chrony.conf.ctrlz-orig"}},
	} {
		// fail is the index in want of the flush that fails; -1: none.
		fails := []int{-1}
		for i, l := range c.want {
			if strings.HasPrefix(l, "sync ") {
				fails = append(fails, i)
			}
		}
		for _, fail := range fails {
			name := c.name
			if fail >= 0 {
				name += " fails at " + c.want[fail]
			}
			t.Run(name, func(t *testing.T) {
				root := t.TempDir()
				r := shPath(root)
				write := func(rel, body string) {
					p := filepath.Join(root, filepath.FromSlash(rel))
					if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				write("stage/manifest.json", "{}")
				write("stage/packaging/files.conf", "chrony/chrony.conf "+r+"/chrony/chrony.conf 0644\n")
				write("chrony/chrony.conf", "the host's own\n")
				write("versions/.keep", "")
				if c.run == "apply_rollback_version" || c.run == "keep_copy" {
					write("upgrade/node/8/manifest.json", "{}")
					write("upgrade/node/8/chrony.conf.prev", "x")
					write("versions/node.old", "")
				}
				// The stand-in fails on the nth flush: two flushes of a run can be the same call.
				nth := 0
				for i := 0; i <= fail; i++ {
					if strings.HasPrefix(c.want[i], "sync ") {
						nth++
					}
				}
				script := "set -eu\nLOG=" + r + "/log\nSTAGE=" + r + "/stage\nVERSION=9\nLEAVING=8\n" +
					"KEEP=" + r + "/upgrade/node\nPREV_VERSION=\nCHRONY_PREV=\nCHRONY_ORIG_NEW=0\nCHRONY_WAS_HERE=\n" +
					`die() { echo "die: $*"; exit 1; }
note() { printf '%s\n' "$*" >>"$LOG"; }
FLUSHES=0
sync() { note "sync $*"; FLUSHES=$((FLUSHES + 1)); [ "$FLUSHES" != ` + strconv.Itoa(nth) + ` ]; }
# The mode of -m is not what is tested, and Git's shell on Windows refuses it.
mkdir() { for d; do :; done; command mkdir -p "$d"; }
mv() { note "mv $*"; command mv "$@"; }
rm() { case $* in *chrony.conf.prev) note "rm $*" ;; esac; command rm "$@"; }
install() { for d; do :; done; command mkdir -p "$d"; }
prune_copies() { note prune; }
pkg_here() { return 1; }
put() { note put; }
`
				for _, f := range []string{"keep_copy", "write_version", "flush_host", "apply_version", "apply_rollback_version", "put_chrony_conf"} {
					script += shFunc(t, raw, f)
				}
				if c.run == "keep_copy" {
					write("versions/node.running", "8\n")
				}
				script = strings.ReplaceAll(script, "/var/lib/ctrlz-upgrade", r+"/upgrade")
				script = strings.ReplaceAll(script, "/etc/ctrlz/versions", r+"/versions")
				script = strings.ReplaceAll(script, "/etc/chrony/chrony.conf", r+"/chrony/chrony.conf")
				write("run.sh", script+c.run+"\necho done\n")
				out, err := exec.Command(sh, shPath(filepath.Join(root, "run.sh"))).CombinedOutput()
				var x *exec.ExitError
				if err != nil && !errors.As(err, &x) {
					t.Fatal(err)
				}
				b, err2 := os.ReadFile(filepath.Join(root, "log"))
				if err2 != nil {
					t.Fatalf("nothing was called: %v\n%s", err2, out)
				}
				got := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(b), r+"/", "R/")), "\n")
				if fail < 0 {
					if err != nil || !slices.Equal(got, c.want) {
						t.Fatalf("caught: a flush dropped or misplaced\nexit %v\ngot  %q\nwant %q\noutput:\n%s", err, got, c.want, out)
					}
					return
				}
				if err == nil || strings.Contains(string(out), "done") || !strings.Contains(string(out), "die: ") {
					t.Fatalf("caught: a failed flush that does not end the run\nexit %v\n%s", err, out)
				}
				if !slices.Equal(got, c.want[:fail+1]) {
					t.Errorf("caught: the run went on after a failed flush\ngot  %q\nwant %q", got, c.want[:fail+1])
				}
				// Only a failure of the first flush is before the name that follows it.
				if nth != 1 {
					return
				}
				for _, p := range c.gone {
					if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(p))); err == nil {
						t.Errorf("caught: %s has its name although its content was not flushed", p)
					}
				}
				for _, p := range c.there {
					if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(p))); err != nil {
						t.Errorf("caught: %s went although the run failed", p)
					}
				}
			})
		}
	}
}

// The record of an `unbound` run is read after a power cut inside apt, so it is on disk before apt is
// asked, and a record that could not be written is not left to say that apt may have run.
func TestApplyDebsShFlushesTheRecordBeforeApt(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on this machine")
	}
	old := []fakePkg{{name: "unbound", version: "1"}, {name: "libunbound8", version: "1"}, {name: "dns-root-data", version: "1"}}
	set := []fakePkg{{name: "unbound", version: "2"}, {name: "libunbound8", version: "2"}, {name: "dns-root-data", version: "2"}}
	for _, c := range []struct {
		name, fails string
		code        int
		ran         []string
		record      string
	}{
		{name: "both flushes work", ran: []string{"sync before.new", "sync DIR"}, record: "record kept"},
		{name: "the record does not flush", fails: "before.new", code: 1, ran: []string{"sync before.new"}, record: "record gone"},
		{name: "the directory does not flush", fails: "DIR", code: 1, ran: []string{"sync before.new", "sync DIR"}, record: "record gone"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := fakeHost{mode: "unbound", before: "unbound 9\n", host: old, set: set, after: set, syncFails: c.fails}
			code, _, ran, out := runFake(t, sh, h)
			lines := strings.Split(ran, "\n")
			if code != c.code || len(lines) < len(c.ran) || !slices.Equal(lines[:len(c.ran)], c.ran) {
				t.Fatalf("caught: the record not flushed before apt\nexit %d, want %d\nran %q, want it to begin %q\n%s", code, c.code, lines, c.ran, out)
			}
			if apt := strings.Contains(ran, "apt "); apt != (c.code == 0) {
				t.Errorf("caught: apt run = %v after %q\n%s", apt, c.fails, out)
			}
			if !strings.Contains(out, c.record) {
				t.Errorf("caught: want %q\n%s", c.record, out)
			}
		})
	}
}
