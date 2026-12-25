package pkgcheck

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The resolver refusal and the host-downloads step of node.sh (p6-ops 9.6, T-366, T-561).
// Both are cut out of the real node.sh between their markers, so the test runs the shipped
// text and not a copy of it; the files and the directories are arguments of the functions
// for this reason. The scenarios of the container run (internal/installtest) run the whole
// script on GitHub.

// nodeBlock returns the lines of node.sh between the marker lines ">>> name" and "<<< name".
func nodeBlock(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(realPackaging, "install", "node.sh"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	in := false
	for _, l := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(l, "# >>> "+name):
			in = true
		case strings.HasPrefix(l, "# <<< "+name):
			if !in {
				t.Fatalf("node.sh: %q ends before it starts", name)
			}
			return strings.Join(out, "\n")
		case in:
			out = append(out, l)
		}
	}
	t.Fatalf("node.sh: block %q not found", name)
	return ""
}

// hostShells are the shells the block runs in: the host's sh, and dash where there is one,
// because the script is POSIX sh and dash is what Ubuntu runs it with.
func hostShells(t *testing.T) []string {
	t.Helper()
	var out []string
	if sh, err := exec.LookPath("sh"); err == nil {
		out = append(out, sh)
	}
	if dash, err := exec.LookPath("dash"); err == nil {
		out = append(out, dash)
	}
	if len(out) == 0 {
		t.Skip("no sh on this machine")
	}
	return out
}

func runShell(t *testing.T, sh, script string, path string) (string, int) {
	t.Helper()
	cmd := exec.Command(sh, "-c", script)
	cmd.Env = os.Environ()
	if path != "" {
		// Exactly this PATH, so a tool of the machine cannot answer for a stub.
		cmd.Env = append(cmd.Env, "PATH="+path)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	rc := 0
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		rc = ee.ExitCode()
	}
	return out.String(), rc
}

// resolverScript is a script that holds the options node.sh holds when it reaches the check,
// the block, and a call on the two files. die ends it with exit 3, as node.sh's ends with 1.
func resolverScript(t *testing.T, fleet string, extra []string, files ...string) string {
	t.Helper()
	var sl []string
	for _, f := range files {
		sl = append(sl, filepath.ToSlash(f))
	}
	free := ""
	if len(extra) == 2 {
		free = "FREE_BIND=" + extra[0] + "; FREE_ADV=" + extra[1] + "\n"
	} else {
		free = "FREE_BIND=; FREE_ADV=\n"
	}
	// set -f is node.sh's own line near the top (pkgcheck holds that it is there).
	return "set -eu\nset -f\ndie() { echo \"die: $*\" >&2; exit 3; }\n" +
		"DNS_BIND=192.0.2.1; DNS_ADV=192.0.2.1; PROXY_BIND=192.0.2.2; PROXY_ADV=192.0.2.2\n" + free +
		"FLEET='" + fleet + "'\n" + nodeBlock(t, "resolver check") + "\ncheck_resolver " + strings.Join(sl, " ") + "\necho fine\n"
}

func TestNodeShRefusesAHostResolverThatNamesANodeInAnySpelling(t *testing.T) {
	const v6 = "2001:db8:0:0:0:0:0:1"
	freeOpts := []string{"192.0.2.3", "192.0.2.3"}
	cases := []struct {
		name, line, fleet string
		extra             []string
		second            bool   // the line is in the second file
		want              string // text of the refusal, empty when the host is fine
	}{
		{"dns bind", "nameserver 192.0.2.1", "", nil, false, "an address of this node"},
		{"proxy address in the second file", "nameserver 192.0.2.2", "", nil, true, "an address of this node"},
		{"tab and trailing text", "nameserver\t192.0.2.1\t# ours", "", nil, false, "an address of this node"},
		{"free address", "nameserver 192.0.2.3", "", freeOpts, false, "an address of this node"},
		{"fleet address", "nameserver 198.51.100.7", "198.51.100.7,203.0.113.9", nil, false, "node of the fleet"},
		{"fleet, second entry", "nameserver 203.0.113.9", "198.51.100.7,203.0.113.9", nil, true, "node of the fleet"},
		{"fleet ipv6 upper case", "nameserver 2001:DB8::1", v6, nil, false, "node of the fleet"},
		{"fleet ipv6 compressed", "nameserver 2001:db8::1", "2001:0DB8:0000::0001", nil, false, "node of the fleet"},
		{"fleet ipv6 with a zone", "nameserver 2001:db8::1%eth0", v6, nil, false, "node of the fleet"},
		{"fleet ipv6 in brackets", "nameserver [2001:db8::1]", v6, nil, false, "node of the fleet"},
		{"ipv4-mapped ipv6 of an ipv4 node", "nameserver ::ffff:198.51.100.7", "198.51.100.7", nil, false, "node of the fleet"},
		{"ipv4-mapped in hex groups", "nameserver ::FFFF:c633:6407", "198.51.100.7", nil, false, "node of the fleet"},
		{"ipv4 against an ipv6-spelled fleet entry", "nameserver 198.51.100.7", "::ffff:198.51.100.7", nil, false, "node of the fleet"},
		{"a leading zero is not read", "nameserver 192.000.2.1", "", nil, false, "can compare"},
		{"garbage is not read", "nameserver not-an-address", "", nil, false, "can compare"},
		{"a star is a character", "nameserver *", "", nil, false, "can compare"},
		{"a fleet entry that is no address", "nameserver 9.9.9.9", "198.51.100.7,ab.cd", nil, false, "bad --fleet-dns-ips"},
		// Hosts that are fine.
		{"the resolved stub", "nameserver 127.0.0.53", "", nil, false, ""},
		{"a neighbour address", "nameserver 192.0.2.10", "", nil, false, ""},
		{"a public resolver", "nameserver 9.9.9.9", "198.51.100.7", nil, false, ""},
		{"a nameserver in a comment", "# nameserver 192.0.2.1", "", nil, false, ""},
		{"the word only in options", "options nameserver 192.0.2.1", "", nil, false, ""},
		{"another ipv6", "nameserver 2001:db8::2", v6, nil, false, ""},
		{"a free address that is not set", "nameserver 192.0.2.3", "", nil, false, ""},
	}
	for _, sh := range hostShells(t) {
		for _, c := range cases {
			dir := t.TempDir()
			first, second := filepath.Join(dir, "resolved.conf"), filepath.Join(dir, "resolv.conf")
			quiet := "# generated\nnameserver 127.0.0.53\n"
			l1, l2 := "# generated\n"+c.line+"\n", quiet
			if c.second {
				l1, l2 = quiet, l1
			}
			for p, b := range map[string]string{first: l1, second: l2} {
				if err := os.WriteFile(p, []byte(b), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			out, rc := runShell(t, sh, resolverScript(t, c.fleet, c.extra, first, second), "")
			name := filepath.Base(sh) + ": " + c.name
			if c.want == "" {
				if rc != 0 || !strings.Contains(out, "fine") {
					t.Errorf("%s: a fine host was refused (exit %d)\n%s", name, rc, out)
				}
				continue
			}
			if rc != 3 || !strings.Contains(out, c.want) || strings.Contains(out, "fine") {
				t.Errorf("%s: exit %d, want a refusal with %q\n%s", name, rc, c.want, out)
			}
		}
	}
}

// node.sh runs with set -f, so a star in a nameserver line stays a star and is not matched
// against the files of the root caller's working directory (O11N-r1-3). This test sets it as
// node.sh does and runs in a directory that holds a file named like a good address.
func TestNodeShResolverCheckDoesNotExpandGlobsInResolverLines(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(realPackaging, "install", "node.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\nset -f\n") {
		t.Fatal("node.sh no longer sets -f")
	}
	for _, sh := range hostShells(t) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "9.9.9.9"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		conf := filepath.Join(dir, "resolv.conf")
		if err := os.WriteFile(conf, []byte("nameserver *\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		script := "cd '" + filepath.ToSlash(dir) + "'\n" + resolverScript(t, "", nil, conf)
		out, rc := runShell(t, sh, script, "")
		if rc != 3 || !strings.Contains(out, "can compare") {
			t.Errorf("%s: a star in a nameserver line was expanded: exit %d\n%s", filepath.Base(sh), rc, out)
		}
	}
}

func TestNodeShResolverCheckHandlesMissingFilesCRAndAGoodLineBeforeABadOne(t *testing.T) {
	for _, sh := range hostShells(t) {
		dir := t.TempDir()
		missing := filepath.Join(dir, "none.conf")
		present := filepath.Join(dir, "resolv.conf")
		if out, rc := runShell(t, sh, resolverScript(t, "", nil, missing, missing+"2"), ""); rc != 0 {
			t.Fatalf("%s: a host with no resolver file was refused: exit %d\n%s", filepath.Base(sh), rc, out)
		}
		// The address is on the second line of a file that also holds a good one, with a CR
		// before each line end.
		if err := os.WriteFile(present, []byte("nameserver 9.9.9.9\r\nnameserver 192.0.2.1\r\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out, rc := runShell(t, sh, resolverScript(t, "", nil, missing, present), "")
		if rc != 3 || !strings.Contains(out, "an address of this node") {
			t.Fatalf("%s: exit %d\n%s", filepath.Base(sh), rc, out)
		}
		// Only 64 KiB are read: the same line after that is not seen, and a long comment
		// does not hang or fail the check.
		big := strings.Repeat("# padding padding padding padding padding padding padding\n", 1300) + "nameserver 192.0.2.1\n"
		if len(big) <= 65536 {
			t.Fatal("test file is too small")
		}
		if err := os.WriteFile(present, []byte(big), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, rc := runShell(t, sh, resolverScript(t, "", nil, present), ""); rc != 0 {
			t.Fatalf("%s: a line past 64 KiB was read: exit %d\n%s", filepath.Base(sh), rc, out)
		}
	}
}

// downloadsScript runs stop_host_downloads over the given directories with stub systemctl
// and snap in front of PATH. A stub fails for the names listed in failing.
func runDownloads(t *testing.T, sh string, withSnap bool, failing []string, dirs ...string) (calls string, out string, rc int) {
	t.Helper()
	bin := t.TempDir()
	log := filepath.ToSlash(filepath.Join(bin, "calls.log"))
	fail := strings.Join(failing, " ")
	// systemctl mask --now UNIT: the unit is the third argument.
	// What it says of snapd.service: enabled and running, unless failing holds "snapd:<word>", or "snapd:<word>+active".
	word, active := "enabled", "0"
	for _, f := range failing {
		if w, ok := strings.CutPrefix(f, "snapd:"); ok {
			word, active = w, "3"
			if w, ok := strings.CutSuffix(w, "+active"); ok {
				word, active = w, "0"
			}
		}
	}
	sysctl := "#!/bin/sh\nprintf 'systemctl %s\\n' \"$*\" >>\"" + log + "\"\ncase ${1:-} in is-enabled) echo " + word + "; [ " + word + " = enabled ]; exit ;; is-active) exit " + active + " ;; esac\nfor f in " + fail + "; do [ \"$f\" = \"${3:-}\" ] && exit 1; done\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(sysctl), 0o755); err != nil {
		t.Fatal(err)
	}
	if withSnap {
		snap := "#!/bin/sh\nprintf 'snap %s\\n' \"$*\" >>\"" + log + "\"\n[ -e \"" + filepath.ToSlash(filepath.Join(bin, "snap.fail")) + "\" ] && exit 1\nexit 0\n"
		if err := os.WriteFile(filepath.Join(bin, "snap"), []byte(snap), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, f := range failing {
			if f == "snap" {
				_ = os.WriteFile(filepath.Join(bin, "snap.fail"), nil, 0o644)
			}
		}
	}
	var sl []string
	for _, d := range dirs {
		sl = append(sl, "'"+filepath.ToSlash(d)+"'")
	}
	script := "set -eu\ndie() { echo \"die: $*\" >&2; exit 3; }\n" + nodeBlock(t, "host downloads") + "\nstop_host_downloads " + strings.Join(sl, " ") + "\necho done\n"
	// PATH is the stub directory alone: the block uses builtins and the two stubs, and a
	// machine that has a real snap (a GitHub runner does) must not be asked to hold refreshes.
	out, rc = runShell(t, sh, script, filepath.ToSlash(bin))
	b, _ := os.ReadFile(filepath.Join(bin, "calls.log"))
	return string(b), out, rc
}

var downloadUnits = []string{
	"apt-daily.timer", "apt-daily.service", "apt-daily-upgrade.timer", "apt-daily-upgrade.service", "motd-news.timer",
	"motd-news.service", "esm-cache.service", "apt-news.service", "update-notifier-motd.timer", "update-notifier-motd.service", "fwupd-refresh.timer", "fwupd-refresh.service",
	"update-notifier-download.timer", "update-notifier-download.service",
}

func touchUnits(t *testing.T, dir string, units ...string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, u := range units {
		if err := os.WriteFile(filepath.Join(dir, u), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNodeShTurnsOffTheHostsDownloadsThatExistAndHoldsSnap(t *testing.T) {
	for _, sh := range hostShells(t) {
		name := filepath.Base(sh)
		lib, etc := t.TempDir(), t.TempDir()
		// The units are split over two directories, as a host has them (a package's in /lib,
		// an admin's link in /etc), and one is absent altogether.
		touchUnits(t, lib, downloadUnits[:6]...)
		touchUnits(t, etc, downloadUnits[6:]...)
		_ = os.Remove(filepath.Join(etc, "fwupd-refresh.timer"))
		calls, out, rc := runDownloads(t, sh, true, nil, lib, etc, filepath.Join(lib, "no-such-dir"))
		if rc != 0 || !strings.Contains(out, "done") {
			t.Fatalf("%s: exit %d\n%s", name, rc, out)
		}
		for _, u := range downloadUnits {
			has := strings.Contains(calls, "systemctl mask --now "+u+"\n")
			if u == "fwupd-refresh.timer" {
				if has {
					t.Errorf("%s: a unit the host does not have was masked", name)
				}
				continue
			}
			if !has {
				t.Errorf("%s: %s was not turned off:\n%s", name, u, calls)
			}
		}
		if !strings.Contains(calls, "snap refresh --hold\n") {
			t.Errorf("%s: snap refresh was not held:\n%s", name, calls)
		}
	}
}

func TestNodeShDownloadsStepTouchesNothingOfAHostThatHasNoneOfThem(t *testing.T) {
	for _, sh := range hostShells(t) {
		calls, out, rc := runDownloads(t, sh, false, nil, t.TempDir())
		if rc != 0 {
			t.Fatalf("%s: exit %d\n%s", filepath.Base(sh), rc, out)
		}
		if strings.Contains(calls, "systemctl") {
			t.Errorf("%s: systemctl ran on a host with no download unit:\n%s", filepath.Base(sh), calls)
		}
	}
}

// A host whose administrator masked snapd holds nothing and downloads nothing: the install ends well there. A daemon that is only
// disabled is started again at the next boot (snapd.seeded.service requires its socket), and a masked one that still runs refreshes until
// it stops, so the failed hold is reported for both.
func TestNodeShPassesAHostWhoseSnapDaemonIsMasked(t *testing.T) {
	for _, sh := range hostShells(t) {
		name := filepath.Base(sh)
		if _, out, rc := runDownloads(t, sh, true, []string{"snap", "snapd:masked"}, t.TempDir()); rc != 0 || !strings.Contains(out, "done") {
			t.Errorf("%s: a host without a snap daemon was failed: exit %d\n%s", name, rc, out)
		}
		for _, state := range []string{"snapd:disabled", "snapd:masked-runtime", "snapd:masked+active"} {
			if _, out, rc := runDownloads(t, sh, true, []string{"snap", state}, t.TempDir()); rc != 3 || !strings.Contains(out, "snap-refresh-hold") {
				t.Errorf("%s: %s, and the failed hold was not reported: exit %d\n%s", name, state, rc, out)
			}
		}
	}
}

func TestNodeShDownloadsStepTriesAllAndNamesWhatFailed(t *testing.T) {
	for _, sh := range hostShells(t) {
		name := filepath.Base(sh)
		dir := t.TempDir()
		touchUnits(t, dir, downloadUnits...)
		calls, out, rc := runDownloads(t, sh, true, []string{"apt-daily.timer", "esm-cache.service", "snap"}, dir)
		if rc != 3 {
			t.Fatalf("%s: a failed mask did not fail the step: exit %d\n%s", name, rc, out)
		}
		for _, w := range []string{"apt-daily.timer", "esm-cache.service", "snap-refresh-hold", "node is installed"} {
			if !strings.Contains(out, w) {
				t.Errorf("%s: the message does not name %q:\n%s", name, w, out)
			}
		}
		if strings.Contains(out, "motd-news") {
			t.Errorf("%s: a unit that was turned off is named as failed:\n%s", name, out)
		}
		// One failure does not stop the rest.
		for _, u := range downloadUnits {
			if !strings.Contains(calls, "systemctl mask --now "+u+"\n") {
				t.Errorf("%s: %s was not tried after an earlier failure", name, u)
			}
		}
		if !strings.Contains(calls, "snap refresh --hold\n") {
			t.Errorf("%s: snap was not tried after an earlier failure", name)
		}
	}
}

// An address of the options with no canonical form (a leading zero) is refused by the check
// itself, before node.sh makes the token directory or fetches a byte (O11N-r2-3). The container
// scenario bad-addresses holds the same end to end; this holds the die in the block.
func TestNodeShResolverCheckRefusesAnOwnAddressThatHasNoCanonicalForm(t *testing.T) {
	for _, sh := range hostShells(t) {
		script := strings.Replace(resolverScript(t, "", nil),
			"DNS_BIND=192.0.2.1; DNS_ADV=192.0.2.1;", "DNS_BIND=10.0.0.05; DNS_ADV=10.0.0.05;", 1)
		out, rc := runShell(t, sh, script, "")
		if rc != 3 || !strings.Contains(out, "is not an address") || strings.Contains(out, "fine") {
			t.Errorf("%s: exit %d, want a refusal with \"is not an address\"\n%s", filepath.Base(sh), rc, out)
		}
	}
}
