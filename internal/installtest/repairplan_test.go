package installtest

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// Which files apply-debs.sh names when it prints how to repair a host. The script runs here with
// stand-ins for dpkg, dpkg-query, dpkg-deb and apt-get over a table of packages, so that a change of
// the choice is seen without a container. It proves only what the script decides from what it is
// told; that real dpkg takes the printed commands is what the os-* scenarios prove.

// planPkg is one package of the stand-in host or set. Versions are plain numbers, which is all the
// stand-in dpkg compares.
type planPkg struct {
	name, version, status           string
	eflag, pre, depends, breaks, cf string
}

var planStubs = map[string]string{
	"id": "echo 0\n",
	"dpkg": `[ "$1" = --compare-versions ] || exit 2
a=${2:-0} b=${4:-0}
case $3 in
lt | '<<') [ "$a" -lt "$b" ] ;;
le | '<=') [ "$a" -le "$b" ] ;;
eq | '=') [ "$a" -eq "$b" ] ;;
ge | '>=') [ "$a" -ge "$b" ] ;;
gt | '>>') [ "$a" -gt "$b" ] ;;
*) exit 2 ;;
esac
`,
	"dpkg-query": `exec awk -F '\t' -v fmt="${2#-f=}" -v only="${3:-}" '
only != "" && $1 != only { next }
{
	found = 1
	o = fmt
	gsub(/[$][{]db:Status-Status[}]/, $2, o)
	gsub(/[$][{]db:Status-Eflag[}]/, $3, o)
	gsub(/[$][{]db:Status-Want[}]/, "install", o)
	gsub(/[$][{]Package[}]/, $1, o)
	gsub(/[$][{]Version[}]/, $4, o)
	gsub(/[$][{]Pre-Depends[}]/, $5, o)
	gsub(/[$][{]Depends[}]/, $6, o)
	gsub(/[$][{]Breaks[}]/, $7, o)
	gsub(/[$][{]Conflicts[}]/, $8, o)
	gsub(/[$][{]Provides[}]/, "", o)
	printf "%s", o
}
END { if (only != "" && !found) exit 1 }' "$FAKEDB"
`,
	"dpkg-deb": `[ "$1" = --field ] || exit 2
exec awk -v f="$3" 'index($0, f ": ") == 1 { print substr($0, length(f) + 3) }' "$2"
`,
	// Only `check` reaches apt in these cases: a repair never does.
	"apt-get": `case " $* " in
*" check "*)
	[ -e "$FAKEDB.broken" ] || exit 0
	echo "E: Unmet dependencies."
	exit 100
	;;
esac
exit 99
`,
}

// shPath is p as the shell of this machine reads it (Git's sh on Windows takes /c/... paths).
func shPath(p string) string {
	p = filepath.ToSlash(p)
	if runtime.GOOS == "windows" && len(p) > 1 && p[1] == ':' {
		p = "/" + strings.ToLower(p[:1]) + p[2:]
	}
	return p
}

// runPlan runs `apply-debs.sh os` for host against set and returns its exit code, the commands it
// printed with the set's directory written as SET/, and all of its output.
func runPlan(t *testing.T, sh string, host, set []planPkg, aptBroken bool) (int, []string, string) {
	t.Helper()
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range planStubs {
		write("bin/"+name, "#!/bin/sh\n"+body)
	}
	var db strings.Builder
	for _, p := range host {
		status, eflag := p.status, p.eflag
		if status == "" {
			status = "installed"
		}
		if eflag == "" {
			eflag = "ok"
		}
		db.WriteString(strings.Join([]string{p.name, status, eflag, p.version, p.pre, p.depends, p.breaks, p.cf}, "\t") + "\n")
	}
	write("db", db.String())
	if aptBroken {
		write("db.broken", "")
	}
	for _, p := range set {
		body := "Package: " + p.name + "\nVersion: " + p.version + "\n"
		for _, f := range [][2]string{{"Pre-Depends", p.pre}, {"Depends", p.depends}, {"Breaks", p.breaks}, {"Conflicts", p.cf}} {
			if f[1] != "" {
				body += f[0] + ": " + f[1] + "\n"
			}
		}
		write("stage/debs/"+p.name+"_"+p.version+"_all.deb", body)
	}
	if err := os.MkdirAll(filepath.Join(root, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "packaging", "install", "apply-debs.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	const path = "\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
	if !strings.Contains(script, path) {
		t.Fatal("the PATH line of apply-debs.sh changed: the stand-ins would not be used")
	}
	script = strings.Replace(script, path, "\nPATH=\""+shPath(root)+"/bin:/usr/bin:/bin\"\n", 1)
	// Nothing of the machine that runs the test is read or written.
	for _, r := range [][2]string{{"/var/lib/dpkg/", "/dpkg/"}, {"/var/log/", "/log/"}, {"/var/run/reboot-required", "/reboot-required"}, {"/usr/sbin/policy-rc.d", "/policy-rc.d"}} {
		script = strings.ReplaceAll(script, r[0], shPath(root)+r[1])
	}
	write("apply-debs.sh", script)

	cmd := exec.Command(sh, shPath(filepath.Join(root, "apply-debs.sh")), "os", "--stage", shPath(filepath.Join(root, "stage")))
	cmd.Env = append(os.Environ(), "FAKEDB="+shPath(filepath.Join(root, "db")), "TMPDIR="+shPath(filepath.Join(root, "tmp")))
	out, err := cmd.CombinedOutput()
	code := 0
	var x *exec.ExitError
	switch {
	case errors.As(err, &x):
		code = x.ExitCode()
	case err != nil:
		t.Fatal(err)
	}
	var cmds []string
	for _, l := range strings.Split(string(out), "\n") {
		if c, ok := strings.CutPrefix(l, "ctrlz-install:   sudo "); ok {
			cmds = append(cmds, strings.ReplaceAll(c, shPath(filepath.Join(root, "stage", "debs"))+"/", "SET/"))
		}
	}
	return code, cmds, string(out)
}

func TestRepairNamesOnlyWhatItCanWithoutBreakingTheHost(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on this machine")
	}
	const (
		configure = "dpkg --force-confold --configure -a"
		unpack    = "dpkg --force-confold --auto-deconfigure --unpack "
		install   = "dpkg --force-confold --auto-deconfigure --install "
	)
	lib2 := []planPkg{{name: "foo", version: "2", depends: "libfoo (= 2)"}, {name: "libfoo", version: "2"}}
	fooUnpacked := planPkg{name: "foo", version: "2", status: "unpacked", depends: "libfoo (= 2)"}
	for _, c := range []struct {
		// name says what the host looks like; mutation is the change of the script the case catches.
		name, mutation string
		host, set      []planPkg
		aptBroken      bool
		code           int
		commands       []string
		says           string
	}{
		{
			name:     "a newer library of the set that nothing broken needs",
			mutation: "every older file of the set unpacked",
			host:     []planPkg{{name: "bar", version: "2", status: "unpacked"}, {name: "libfoo", version: "1"}, {name: "libfoo-dev", version: "1", depends: "libfoo (= 1)"}},
			set:      []planPkg{{name: "bar", version: "2"}, {name: "libfoo", version: "2"}},
			code:     10, commands: []string{configure},
		},
		{
			name:     "the repair needs a library that a package of the host pins",
			mutation: "what the host's packages need not looked at",
			host:     []planPkg{fooUnpacked, {name: "libfoo", version: "1"}, {name: "libfoo-dev", version: "1", depends: "libfoo (= 1)"}},
			set:      lib2,
			code:     10, commands: []string{configure}, says: "libfoo-dev needs libfoo (= 1), which unpacking the files of this set would break",
		},
		{
			name:     "a new file breaks a package of the host",
			mutation: "the Breaks of the files not looked at",
			host:     []planPkg{fooUnpacked, {name: "libfoo", version: "1"}, {name: "baz", version: "1"}},
			set:      []planPkg{lib2[0], {name: "libfoo", version: "2", breaks: "baz (<< 2)"}},
			code:     10, commands: []string{configure}, says: "libfoo of this set breaks baz (<< 2)",
		},
		{
			name:     "a package of the host breaks the new version",
			mutation: "the Breaks of the host's packages not looked at",
			host:     []planPkg{fooUnpacked, {name: "libfoo", version: "1"}, {name: "baz", version: "1", breaks: "libfoo (>= 2)"}},
			set:      lib2,
			code:     10, commands: []string{configure}, says: "baz on this host breaks or conflicts with libfoo (>= 2)",
		},
		{
			name:     "the package that pins the one unpacked moves with it",
			mutation: "nothing added for what the host's packages need",
			host:     []planPkg{{name: "libfoo", version: "2", status: "unpacked"}, {name: "foo", version: "1", depends: "libfoo (= 1)"}},
			set:      lib2,
			code:     10, commands: []string{unpack + "SET/foo_2_all.deb", configure},
		},
		{
			name:     "the host is newer than the set in the library",
			mutation: "a file older than the host's version taken",
			host:     []planPkg{{name: "libfoo", version: "3", status: "unpacked"}, {name: "foo", version: "1", depends: "libfoo (= 1)"}},
			set:      lib2,
			code:     10, commands: []string{configure}, says: "this host has libfoo 3, newer than the 2 of the set",
		},
		{
			name:     "a pre-dependency is unpacked already",
			mutation: "no configure step before the unpack",
			host:     []planPkg{{name: "py", version: "2", status: "half-configured"}, {name: "px", version: "1", depends: "py (= 1)"}},
			set:      []planPkg{{name: "px", version: "2", pre: "py (= 2)"}, {name: "py", version: "2"}},
			code:     10, commands: []string{"dpkg --force-confold --configure py", unpack + "SET/px_2_all.deb", configure},
		},
		{
			name:     "what is installed ahead needs another file of the set",
			mutation: "only the Pre-Depends of a step followed",
			host:     []planPkg{{name: "bar", version: "4", status: "unpacked", depends: "foo (>= 5)"}, {name: "foo", version: "4"}, {name: "libpre", version: "1"}, {name: "libz", version: "1"}},
			set:      []planPkg{{name: "bar", version: "4", depends: "foo (>= 5)"}, {name: "foo", version: "5", pre: "libpre (= 2)"}, {name: "libpre", version: "2", depends: "libz (>= 2)"}, {name: "libz", version: "2"}},
			code:     10, commands: []string{install + "SET/libz_2_all.deb", install + "SET/libpre_2_all.deb", unpack + "SET/foo_5_all.deb", configure},
		},
		{
			name:     "a newer version that cannot be met stays out",
			mutation: "every broken package kept in the plan",
			host:     []planPkg{{name: "bar", version: "4", status: "unpacked"}},
			set:      []planPkg{{name: "bar", version: "5", depends: "libgone"}},
			code:     10, commands: []string{configure}, says: "bar stays as it is",
		},
		{
			name:     "a package that must be reinstalled stays in",
			mutation: "a half-installed package dropped with the rest",
			host:     []planPkg{{name: "bar", version: "4", status: "half-installed", eflag: "reinstreq"}},
			set:      []planPkg{{name: "bar", version: "5", depends: "libgone"}},
			code:     10, commands: []string{unpack + "SET/bar_5_all.deb", configure},
		},
		{
			name:      "nothing to install on a host with a broken dependency",
			mutation:  "no apt-get check before the set counts as done",
			host:      []planPkg{{name: "libfoo", version: "3"}},
			set:       []planPkg{{name: "libfoo", version: "2"}},
			aptBroken: true,
			code:      1, says: "apt finds broken dependencies",
		},
		{
			name:     "nothing to install on a good host",
			mutation: "a good host refused",
			host:     []planPkg{{name: "libfoo", version: "3"}},
			set:      []planPkg{{name: "libfoo", version: "2"}},
			code:     0, says: "nothing to install",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, commands, out := runPlan(t, sh, c.host, c.set, c.aptBroken)
			if code != c.code || !slices.Equal(commands, c.commands) || !strings.Contains(out, c.says) {
				t.Errorf("caught: %s\nexit %d, want %d\ncommands %q\nwant     %q\nwant it to say %q; output:\n%s", c.mutation, code, c.code, commands, c.commands, c.says, out)
			}
		})
	}
}
