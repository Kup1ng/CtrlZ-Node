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

// The control flow of apply-debs.sh with stand-ins for dpkg, dpkg-query, dpkg-deb and apt-get, so
// that it can be run without a container: what changes a host, what is handed to apt, what ends with
// which code. It proves nothing about dpkg or apt; the os-* and apply-debs scenarios do that with the
// real ones. The stand-in apt-get refuses what a real apt 2.8 refused on GitHub, so that a call that
// can only fail there fails here too.

// fakePkg is one package of the stand-in host or set. Versions are plain numbers, which is all the
// stand-in dpkg compares.
type fakePkg struct {
	name, version       string
	status, eflag, want string
	arch                string
}

// fakeHost is what the script runs against.
type fakeHost struct {
	host, set []fakePkg
	// mode is the script's first argument; empty is os.
	mode   string
	repair bool
	// configured is the host after `dpkg --configure -a`; nil leaves it as it is. configureFails,
	// when not empty, is what that run prints before it fails.
	configured     []fakePkg
	configureFails string
	// after is the host after apt's real run.
	after []fakePkg
	// sim is shell code of the dry run; $files are the names of the files it was asked about. It
	// ends with `exit 100` to refuse, or falls through.
	sim       string
	aptBroken bool
	release   string
	// prc, when not empty, is the policy-rc.d the host already has; the output then ends with
	// whether it is still there.
	prc string
}

var fakeStubs = map[string]string{
	"id":     "echo 0\n",
	"setsid": "shift\nexec \"$@\"\n",
	"dpkg": `case $1 in
--print-architecture) echo amd64; exit 0 ;;
--force-confold)
	echo "dpkg $*" >>"$FAKE/ran"
	[ ! -e "$FAKE/configured" ] || cp "$FAKE/configured" "$FAKE/db"
	[ ! -e "${FAKE%/fake}/policy-rc.d" ] || echo services-held >>"$FAKE/ran"
	[ ! -e "$FAKE/configure-fails" ] || { cat "$FAKE/configure-fails"; exit 1; }
	exit 0
	;;
--compare-versions) ;;
*) exit 2 ;;
esac
a=${2:-0} b=${4:-0}
# The version floor of Unbound is under every number of the stand-in.
case $b in 1.19.*) b=0 ;; esac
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
	gsub(/[$][{]db:Status-Want[}]/, $5, o)
	gsub(/[$][{]Package[}]/, $1, o)
	gsub(/[$][{]Version[}]/, $4, o)
	printf "%s", o
}
END { if (only != "" && !found) exit 1 }' "$FAKE/db"
`,
	"dpkg-deb": `[ "$1" != --fsys-tarfile ] || exec tar -cf - -C "$FAKE/root" ./usr/share/dns/root.ds
[ "$1" = --field ] || exit 2
exec awk -v f="$3" 'index($0, f ": ") == 1 { print substr($0, length(f) + 3) }' "$2"
`,
	"apt-get": `again=$(awk -F '\t' '$3 == "reinstreq" { print $1 "_" $4 }' "$FAKE/db")
case " $* " in
*" check "*)
	[ -e "$FAKE/apt-broken" ] || [ -n "$again" ] || exit 0
	echo "E: Unmet dependencies."
	exit 100
	;;
esac
# files is what follows install: the names of the files, and of the packages named beside them.
sim=0 files= named= pins= past=0
for a in "$@"; do
	case $a in
	-s) sim=1 ;;
	Dir::Etc::Preferences=*) pins=${a#*=} ;;
	esac
	if [ "$past" = 1 ]; then
		files="$files ${a##*/}"
		case $a in /*) ;; *) named=1 ;; esac
	fi
	[ "$a" != install ] || past=1
done
# What apt 2.8 does before it looks at the command line (CacheFile::CheckDeps), in the dry run and in
# the real one. A package to be installed again needs a file of the version dpkg holds or of the one
# its policy prefers: a newer one by itself, an older one only with a pin of 1000 or more. And files
# alone are refused on a host with a broken dependency.
for r in $again; do
	p=${r%_*} v=${r#*_} w= found=
	[ -z "$pins" ] || w=$(awk -v p="$p" '$1 == "Package:" { of = $2 } of == p && $1 == "Pin:" { v = $3 } of == p && $1 == "Pin-Priority:" && $2 >= 1000 { print v }' "$pins")
	for f in $files; do
		case $f in "${p}"_*_all.deb)
			x=${f#"${p}"_}
			x=${x%_all.deb}
			[ "$x" -lt "$v" ] && [ "$x" != "$w" ] || found=1
			;;
		esac
	done
	[ -z "$found" ] || continue
	echo "E: The package $p needs to be reinstalled, but I can't find an archive for it."
	exit 100
done
if [ -e "$FAKE/apt-broken" ] && [ -z "$named" ]; then
	echo 'The following packages have unmet dependencies:'
	echo "E: Unmet dependencies. Try 'apt --fix-broken install' with no packages (or specify a solution)."
	exit 100
fi
if [ "$sim" = 1 ]; then
	[ ! -e "$FAKE/sim" ] || . "$FAKE/sim"
	exit 0
fi
case " $* " in *" --reinstall "*) files=" --reinstall$files" ;; esac
case " $* " in *" --no-remove "*) ;; *) files=" WITHOUT-NO-REMOVE$files" ;; esac
echo "apt$files" >>"$FAKE/ran"
[ ! -e "$FAKE/after" ] || cp "$FAKE/after" "$FAKE/db"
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

func fakeDB(pkgs []fakePkg) string {
	var db strings.Builder
	or := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	for _, p := range pkgs {
		db.WriteString(strings.Join([]string{p.name, or(p.status, "installed"), or(p.eflag, "ok"), p.version, or(p.want, "install")}, "\t") + "\n")
	}
	return db.String()
}

// runFake runs apply-debs.sh in the mode of h and returns its exit code, the commands it printed for the
// operator with the set's directory written as SET/, what ran that could change the host, and all of
// its output.
func runFake(t *testing.T, sh string, h fakeHost) (code int, commands []string, ran, out string) {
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
	for name, body := range fakeStubs {
		write("bin/"+name, "#!/bin/sh\n"+body)
	}
	write("fake/db", fakeDB(h.host))
	if h.configured != nil {
		write("fake/configured", fakeDB(h.configured))
	}
	if h.after != nil {
		write("fake/after", fakeDB(h.after))
	}
	if h.configureFails != "" {
		write("fake/configure-fails", h.configureFails+"\n")
	}
	if h.sim != "" {
		write("fake/sim", h.sim+"\n")
	}
	if h.aptBroken {
		write("fake/apt-broken", "")
	}
	release := h.release
	if release == "" {
		release = "24.04"
	}
	if h.prc != "" {
		write("policy-rc.d", h.prc)
	}
	write("os-release", "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\""+release+"\"\n")
	// The anchor file the script reads out of the set's dns-root-data.
	write("fake/root/usr/share/dns/root.ds", ". IN DS 38696 8 2 00\n")
	for _, p := range h.set {
		arch := p.arch
		if arch == "" {
			arch = "all"
		}
		write("stage/debs/"+p.name+"_"+p.version+"_all.deb", "Package: "+p.name+"\nVersion: "+p.version+"\nArchitecture: "+arch+"\n")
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
	for _, r := range [][2]string{{"/var/lib/dpkg/", "/dpkg/"}, {"/var/log/", "/log/"}, {"/var/run/reboot-required", "/reboot-required"}, {"/usr/sbin/policy-rc.d", "/policy-rc.d"}, {"/etc/os-release", "/os-release"}} {
		script = strings.ReplaceAll(script, r[0], shPath(root)+r[1])
	}
	write("apply-debs.sh", script)
	if err := os.MkdirAll(filepath.Join(root, "log"), 0o755); err != nil {
		t.Fatal(err)
	}

	mode := h.mode
	if mode == "" {
		mode = "os"
	}
	args := []string{shPath(filepath.Join(root, "apply-debs.sh")), mode, "--stage", shPath(filepath.Join(root, "stage"))}
	if h.repair {
		args = append(args, "--repair")
	}
	cmd := exec.Command(sh, args...)
	cmd.Env = append(os.Environ(), "FAKE="+shPath(filepath.Join(root, "fake")), "TMPDIR="+shPath(filepath.Join(root, "tmp")), "LANGUAGE=de")
	b, err := cmd.CombinedOutput()
	var x *exec.ExitError
	switch {
	case errors.As(err, &x):
		code = x.ExitCode()
	case err != nil:
		t.Fatal(err)
	}
	set := shPath(filepath.Join(root, "stage", "debs")) + "/"
	for _, l := range strings.Split(string(b), "\n") {
		if c, ok := strings.CutPrefix(l, "ctrlz-install:   sudo "); ok {
			commands = append(commands, strings.ReplaceAll(c, set, "SET/"))
		}
	}
	r, err := os.ReadFile(filepath.Join(root, "fake", "ran"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	out = string(b)
	if h.prc != "" {
		state := "kept"
		if _, err := os.Stat(filepath.Join(root, "policy-rc.d")); errors.Is(err, os.ErrNotExist) {
			state = "gone"
		}
		out += "policy-rc.d " + state + "\n"
	}
	return code, commands, strings.TrimSpace(string(r)), out
}

func TestApplyDebsOSOverStandInTools(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on this machine")
	}
	const configure = "dpkg --force-confold --configure -a"
	half := fakePkg{name: "foo", version: "2", status: "half-configured"}
	failed := "dpkg: error processing package foo (--configure):\n installed foo package post-installation script subprocess returned error exit status 1"
	two := []fakePkg{{name: "foo", version: "2"}}
	// A refusal of a group of alternatives as apt prints it: the later ones carry no "Depends:".
	group := func(first string) string {
		return "echo ' foo : Depends: " + first + " or'; echo '                libb but it is not installable'; exit 100"
	}
	// The mark of a run that holds the services, with its time.
	mark := func(since string) string {
		return "#!/bin/sh\n# ctrlz-install: no service starts while the packages install\n[ $(( $(date +%s) - " + since + " )) -lt 3600 ] || exit 0\nexit 101\n"
	}
	const install = "NEEDRESTART_MODE=l apt-get -y --no-remove --no-install-recommends -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=/dev/null -o APT::Get::Purge=false -o APT::Get::AutomaticRemove=false -o Dpkg::Options::=--force-confold install "
	for _, c := range []struct {
		// name says what the host looks like; mutation is the change of the script the case catches.
		name, mutation string
		h              fakeHost
		code           int
		ran            string
		commands       []string
		says, never    []string
	}{
		{
			name:     "nothing to install on a host with a broken dependency",
			mutation: "no apt-get check before the set counts as done",
			h:        fakeHost{host: []fakePkg{{name: "libfoo", version: "3"}}, set: []fakePkg{{name: "libfoo", version: "2"}}, aptBroken: true},
			code:     1, says: []string{"apt finds broken dependencies"},
		},
		{
			name:     "nothing to install on a good host",
			mutation: "a good host refused",
			h:        fakeHost{host: []fakePkg{{name: "libfoo", version: "3"}}, set: []fakePkg{{name: "libfoo", version: "2"}}},
			code:     0, says: []string{"nothing to install"},
		},
		{
			name:     "an unfinished host without --repair",
			mutation: "dpkg run, or a file installed, without the flag",
			h:        fakeHost{host: []fakePkg{half}, set: []fakePkg{{name: "foo", version: "3"}}},
			code:     10, says: []string{"foo 2 is half-configured", "with --repair"},
		},
		{
			name:     "a removal that was cut, without --repair",
			mutation: "a package on its way out taken for one to install",
			h:        fakeHost{host: []fakePkg{{name: "foo", version: "2", status: "half-configured", want: "deinstall"}}, set: two},
			code:     10, commands: []string{"dpkg --remove foo"},
		},
		{
			name:     "a removal that was cut, with --repair",
			mutation: "the set installed over a package the host was removing",
			h:        fakeHost{repair: true, host: []fakePkg{{name: "foo", version: "1", status: "half-installed", want: "purge"}}, set: two},
			code:     10, ran: configure, commands: []string{"dpkg --remove foo"},
		},
		{
			name:     "dpkg finishes what it left",
			mutation: "--repair without dpkg --configure -a",
			h:        fakeHost{repair: true, host: []fakePkg{half}, configured: two, set: two},
			code:     0, ran: configure, says: []string{"nothing to install"},
		},
		{
			name:     "a script fails again and the set cannot replace its package",
			mutation: "the set installed on top of a script that fails",
			h:        fakeHost{repair: true, host: []fakePkg{half, {name: "bar", version: "1"}}, set: []fakePkg{{name: "foo", version: "2"}, {name: "bar", version: "2"}}, configureFails: failed},
			code:     14, ran: configure, says: []string{"the postinst script of foo failed", "no newer version of foo"},
		},
		{
			name:     "a script fails and the set holds a newer version",
			mutation: "a newer file not taken for an unfinished package",
			h:        fakeHost{repair: true, host: []fakePkg{half}, set: []fakePkg{{name: "foo", version: "3"}}, configureFails: failed, after: []fakePkg{{name: "foo", version: "3"}}},
			code:     0, ran: configure + "\napt foo_3_all.deb",
		},
		{
			name:     "one that must be installed again, at the version of the set",
			mutation: "a file of the same version left out, or handed to apt without --reinstall",
			h:        fakeHost{repair: true, host: []fakePkg{{name: "foo", version: "2", status: "half-installed", eflag: "reinstreq"}}, set: two, after: two},
			code:     0, ran: configure + "\napt --reinstall foo=2 foo_2_all.deb",
		},
		{
			name:     "one that must be installed again, older in the set",
			mutation: "a file older than the host's taken",
			h:        fakeHost{repair: true, host: []fakePkg{{name: "foo", version: "3", status: "half-installed", eflag: "reinstreq"}}, set: two},
			code:     15, ran: configure, says: []string{"newer than the set", "cannot finish"},
		},
		{
			name:     "a held package that stays unfinished",
			mutation: "a held package replaced by the repair",
			h:        fakeHost{repair: true, host: []fakePkg{{name: "foo", version: "2", status: "half-configured", want: "hold"}}, set: []fakePkg{{name: "foo", version: "3"}}, configureFails: failed},
			code:     11, ran: configure, commands: []string{"apt-mark unhold foo"},
		},
		{
			name:     "apt refuses while dpkg is still unfinished",
			mutation: "another code, or the files installed all the same",
			h: fakeHost{repair: true, host: []fakePkg{half, {name: "bar", version: "1"}}, set: []fakePkg{{name: "bar", version: "2"}},
				sim: `echo 'E: The package baz needs to be reinstalled, but I can not find an archive for it.'; exit 100`},
			code: 10, ran: configure, says: []string{"needs to be reinstalled", "use a set that also holds what is named"},
		},
		{
			name:     "apt would remove a package while dpkg is still unfinished",
			mutation: "the dry run's Remv not looked at",
			h:        fakeHost{repair: true, host: []fakePkg{half, {name: "bar", version: "1"}}, set: []fakePkg{{name: "bar", version: "2"}}, sim: `echo 'Remv libbar-dev [1]'`},
			code:     10, ran: configure, says: []string{"apt would remove: libbar-dev"},
		},
		{
			name:     "what is missing is in the set, two levels deep",
			mutation: "apt asked once only",
			h: fakeHost{host: []fakePkg{{name: "foo", version: "1"}}, set: []fakePkg{{name: "foo", version: "2"}, {name: "libnew", version: "1"}, {name: "libnew2", version: "1"}},
				sim: `case $files in *libnew_*) ;; *) echo ' foo : Depends: libnew but it is not installable'; exit 100 ;; esac
case $files in *libnew2_*) ;; *) echo ' libnew : Depends: libnew2 but it is not installable'; exit 100 ;; esac`},
			code: 12, says: []string{"installs no new package"},
			commands: []string{install + "SET/foo_2_all.deb SET/libnew_1_all.deb SET/libnew2_1_all.deb"},
		},
		{
			name:     "what is missing needs what nobody has",
			mutation: "a command printed that apt did not accept",
			h: fakeHost{host: []fakePkg{{name: "foo", version: "1"}}, set: []fakePkg{{name: "foo", version: "2"}, {name: "libnew", version: "1"}},
				sim: `case $files in *libnew_*) echo ' libnew : Depends: libgone but it is not installable' ;; *) echo ' foo : Depends: libnew but it is not installable' ;; esac; exit 100`},
			code: 12, says: []string{"does not hold all"},
		},
		{
			name:     "apt refuses the files that hold what is missing for another reason",
			mutation: "something called missing from the set when all of it is there, or apt's last reason not shown",
			h: fakeHost{host: []fakePkg{{name: "foo", version: "1"}, {name: "bar", version: "1"}}, set: []fakePkg{{name: "foo", version: "2"}, {name: "libnew", version: "1"}},
				sim: `echo 'The following packages have unmet dependencies:'
case $files in *libnew_*) echo ' libnew : Breaks: bar (< 2) but 1 is to be installed' ;; *) echo ' foo : Depends: libnew but it is not installable' ;; esac; exit 100`},
			code: 12, says: []string{"apt:  libnew : Breaks: bar", "with these files too"}, never: []string{"does not hold"},
		},
		{
			name:     "the set holds the second of two alternatives",
			mutation: "the lines of the later alternatives not read",
			h: fakeHost{host: []fakePkg{{name: "foo", version: "1"}}, set: []fakePkg{{name: "foo", version: "2"}, {name: "libb", version: "1"}},
				sim: "case $files in *libb_*) exit 0 ;; esac; " + group("liba but it is not installable")},
			code: 12, commands: []string{install + "SET/foo_2_all.deb SET/libb_1_all.deb"}, says: []string{"needs liba | libb"},
		},
		{
			name:     "the host is past the first alternative and the set holds the second",
			mutation: "a group reported newer on the host while another alternative fits",
			h: fakeHost{host: []fakePkg{{name: "foo", version: "1"}, {name: "liba", version: "2"}}, set: []fakePkg{{name: "foo", version: "2"}, {name: "libb", version: "1"}},
				sim: "case $files in *libb_*) exit 0 ;; esac; " + group("liba (= 1) but 2 is to be installed")},
			code: 12, commands: []string{install + "SET/foo_2_all.deb SET/libb_1_all.deb"},
		},
		{
			name:     "the host is past one alternative and the set holds neither",
			mutation: "a group judged by one of its alternatives alone",
			h: fakeHost{host: []fakePkg{{name: "foo", version: "1"}, {name: "liba", version: "2"}}, set: two,
				sim: group("liba (= 1) but 2 is to be installed")},
			code: 13, says: []string{"this host has liba 2, newer than the set allows: it needs liba (= 1) | libb"},
		},
		{
			name:     "a removal of an Unbound package that was cut",
			mutation: "the operator told to remove the resolver",
			h:        fakeHost{host: []fakePkg{{name: "unbound", version: "2", status: "half-configured", want: "deinstall"}}, set: two},
			code:     10, says: []string{"upgrade unbound", "must not be removed"},
		},
		{
			name:     "an Unbound package that no set of this class can replace",
			mutation: "a set asked for that may hold an Unbound package",
			h: fakeHost{repair: true, host: []fakePkg{{name: "unbound", version: "2", status: "half-installed", eflag: "reinstreq"}, {name: "bar", version: "1"}}, set: []fakePkg{{name: "bar", version: "2"}},
				sim: `echo 'E: The package unbound needs to be reinstalled, but I can not find an archive for it.'; exit 100`},
			code: 10, ran: configure + "\nservices-held", says: []string{"upgrade unbound", "without checking the resolvers"}, never: []string{"use a set that also holds"},
		},
		{
			name:     "a repair over what a cut Unbound upgrade left unpacked",
			mutation: "the packages configured without holding the services, or without saying that the resolvers are unchecked",
			h:        fakeHost{repair: true, host: []fakePkg{{name: "unbound", version: "2", status: "unpacked"}}, configured: []fakePkg{{name: "unbound", version: "2"}}, set: two},
			code:     0, ran: configure + "\nservices-held", says: []string{"left unbound", "without checking the resolvers"},
		},
		{
			name:     "a host that speaks another language",
			mutation: "apt and dpkg left to translate the lines the script reads",
			h: fakeHost{host: []fakePkg{{name: "foo", version: "1"}}, set: two, after: two,
				sim: `[ "$LC_ALL" = C.UTF-8 ] && [ -z "${LANGUAGE+set}" ] || exit 100`},
			code: 0, ran: "apt foo_2_all.deb",
		},
		{
			name:     "a fresh mark that is not this run's",
			mutation: "`os` taking away the policy-rc.d that holds another run's services",
			h:        fakeHost{set: two, prc: mark("9999999999")},
			code:     0, says: []string{"policy-rc.d kept"},
		},
		{
			name:     "an expired mark",
			mutation: "a policy-rc.d of a killed run left for ever",
			h:        fakeHost{set: two, prc: mark("1000")},
			code:     0, says: []string{"policy-rc.d gone"},
		},
		{
			name:     "a host whose dependencies were broken before",
			mutation: "the host's own unmet dependency taken for the set's",
			h: fakeHost{host: []fakePkg{{name: "foo", version: "1"}}, set: two, aptBroken: true,
				sim: `echo ' bar : Depends: libbar but it is not installable'; exit 100`},
			code: 1, says: []string{"broken dependencies before this run"},
		},
		{
			name:     "apt names a dependency the host meets",
			mutation: "what the set would take from the host called missing from the host",
			h: fakeHost{host: []fakePkg{{name: "libfoo", version: "1"}, {name: "libfoo-dev", version: "1"}}, set: []fakePkg{{name: "libfoo", version: "2"}},
				sim: `echo ' libfoo-dev : Depends: libfoo (= 1) but 2 is to be installed'; exit 100`},
			code: 1, says: []string{"which this host has (libfoo 1)", "do not resolve"},
		},
		{
			name:     "apt names a file it already has",
			mutation: "a file handed to apt called missing from the set",
			h: fakeHost{host: []fakePkg{{name: "foo", version: "1"}, {name: "libfoo", version: "1"}}, set: []fakePkg{{name: "foo", version: "2"}, {name: "libfoo", version: "2"}},
				sim: `echo ' foo : Depends: libfoo (= 2) but 1 is to be installed'; exit 100`},
			code: 1, says: []string{"do not resolve"},
		},
		{
			name:     "another release of Ubuntu",
			mutation: "the release not looked at",
			h:        fakeHost{release: "26.04", host: []fakePkg{{name: "foo", version: "1"}}, set: two},
			code:     1, says: []string{"not Ubuntu 24.04"},
		},
		{
			name:     "a package of another architecture",
			mutation: "the architecture of the files not looked at",
			h:        fakeHost{host: []fakePkg{{name: "foo", version: "1"}}, set: []fakePkg{{name: "foo", version: "2", arch: "arm64"}}},
			code:     1, says: []string{"built for arm64"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, commands, ran, out := runFake(t, sh, c.h)
			bad := code != c.code || ran != c.ran || !slices.Equal(commands, c.commands)
			for _, s := range c.says {
				bad = bad || !strings.Contains(out, s)
			}
			for _, s := range c.never {
				bad = bad || strings.Contains(out, s)
			}
			if bad {
				t.Errorf("caught: %s\nexit %d, want %d\nran %q, want %q\ncommands %q\nwant     %q\nwant it to say %q; output:\n%s", c.mutation, code, c.code, ran, c.ran, commands, c.commands, c.says, out)
			}
		})
	}
}

// What a cut run leaves, in each mode: a broken dependency, a package that must be installed again, or
// both. apt takes the files then only with a package named beside them, a kept set older than the host
// only with a pin, and the version dpkg already records only with --reinstall.
func TestApplyDebsAfterACutOverStandInTools(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on this machine")
	}
	const configure = "dpkg --force-confold --configure -a"
	// owned is the three packages of the Unbound kinds, unbound and its library at the given versions.
	owned := func(unbound, lib string) []fakePkg {
		return []fakePkg{{name: "dns-root-data", version: "1"}, {name: "libunbound8", version: lib}, {name: "unbound", version: unbound}}
	}
	// half is the same with unbound half written and to be installed again.
	half := func(unbound, lib string) []fakePkg {
		p := owned(unbound, lib)
		p[2].status, p[2].eflag = "half-installed", "reinstreq"
		return p
	}
	foo := []fakePkg{{name: "foo", version: "2"}, {name: "libfoo", version: "2"}}
	for _, c := range []struct {
		name, mutation string
		h              fakeHost
		code           int
		ran            string
		says           []string
	}{
		{
			name:     "a repair apt takes only with a package named",
			mutation: "files alone handed to apt over a broken dependency",
			h: fakeHost{repair: true, aptBroken: true, configureFails: "dpkg: dependency problems prevent configuration of foo:",
				host: []fakePkg{{name: "foo", version: "2", status: "unpacked"}, {name: "libfoo", version: "1"}}, set: foo, after: foo},
			ran: configure + "\napt libfoo=2 libfoo_2_all.deb",
		},
		{
			name:     "a broken dependency left when nothing is unfinished any more",
			mutation: "a package named only while dpkg is still unfinished",
			h: fakeHost{repair: true, aptBroken: true,
				host:       []fakePkg{{name: "foo", version: "1"}, {name: "libfoo", version: "2", status: "unpacked"}},
				configured: []fakePkg{{name: "foo", version: "1"}, {name: "libfoo", version: "2"}}, set: foo, after: foo},
			ran: configure + "\napt foo=2 foo_2_all.deb",
		},
		{
			name:     "a broken host without --repair",
			mutation: "a package named, and the host mended, without the flag",
			h:        fakeHost{aptBroken: true, host: []fakePkg{{name: "foo", version: "1"}}, set: foo[:1], after: foo[:1]},
			code:     1, says: []string{"broken dependencies before this run"},
		},
		{
			name:     "a put-back to a set older than the one to install again",
			mutation: "no pin, or no package named",
			h:        fakeHost{mode: "rollback", aptBroken: true, host: half("3", "4"), set: owned("2", "2"), after: owned("2", "2")},
			ran:      "apt libunbound8=2 libunbound8_2_all.deb unbound_2_all.deb",
		},
		{
			name:     "a put-back of the version dpkg records",
			mutation: "the half written package not installed again",
			h:        fakeHost{mode: "rollback", aptBroken: true, host: half("2", "3"), set: owned("2", "2"), after: owned("2", "2")},
			ran:      "apt --reinstall libunbound8=2 libunbound8_2_all.deb unbound_2_all.deb",
		},
		{
			name:     "a put-back on a whole host",
			mutation: "a whole host handed more than the files",
			h:        fakeHost{mode: "rollback", host: owned("3", "3"), set: owned("2", "2"), after: owned("2", "2")},
			ran:      "apt libunbound8_2_all.deb unbound_2_all.deb",
		},
		{
			name:     "an Unbound upgrade over what a cut one left",
			mutation: "no package named in `unbound`",
			h:        fakeHost{mode: "unbound", aptBroken: true, host: half("2", "3"), set: owned("3", "3"), after: owned("3", "3")},
			ran:      "apt unbound=3 unbound_3_all.deb",
		},
		{
			name:     "an Unbound upgrade cut while its files were written",
			mutation: "the half written package not installed again",
			h:        fakeHost{mode: "unbound", host: half("3", "3"), set: owned("3", "3"), after: owned("3", "3")},
			ran:      "apt --reinstall unbound=3 unbound_3_all.deb",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, _, ran, out := runFake(t, sh, c.h)
			bad := code != c.code || ran != c.ran
			for _, s := range c.says {
				bad = bad || !strings.Contains(out, s)
			}
			if bad {
				t.Errorf("caught: %s\nexit %d, want %d\nran %q, want %q\nwant it to say %q; output:\n%s", c.mutation, code, c.code, ran, c.ran, c.says, out)
			}
		})
	}
}
