// Package pkgcheck is the structural check of the node packaging (p4-nodes 11.2,
// N11): it reads the rendered files of packaging/ and fails on anything that
// widens what the node's processes may do.
//
// Why a parser and not a lint: N11 names two mutants (a polkit rule that allows
// manage-units for every unit, and an agent that may run apt or dpkg) and a test
// must see them. The check reads the same files the install copies, so the
// install and the test cannot drift apart, and it runs on every platform, which
// the container install test does not.
package pkgcheck

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
)

// Finding is one failed rule.
type Finding string

// Unit is a parsed systemd unit: every key's values in file order, per section.
type Unit map[string][]string

// ParseUnit reads a unit file. Comments and blank lines are skipped; a key
// repeated gathers its values; an empty assignment (`CapabilityBoundingSet=`)
// resets in systemd, which Values reflects by clearing earlier values.
func ParseUnit(text string) Unit {
	u := Unit{}
	section := ""
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		if l[0] == '[' && strings.HasSuffix(l, "]") {
			section = l[1 : len(l)-1]
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		key := section + "." + strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if v == "" {
			u[key] = nil
			continue
		}
		u[key] = append(u[key], v)
	}
	return u
}

// One returns the single value of a key, "" when unset, and false when it is set
// more than once (a second assignment could undo the first).
func (u Unit) One(key string) (string, bool) {
	v := u[key]
	switch len(v) {
	case 0:
		return "", true
	case 1:
		return v[0], true
	}
	return "", false
}

// Words returns the space-separated words of all values of a key.
func (u Unit) Words(key string) []string {
	var out []string
	for _, v := range u[key] {
		out = append(out, strings.Fields(v)...)
	}
	return out
}

// Polkit is what a rules file grants.
type Polkit struct {
	User  string
	Units []string
	Verbs []string
	// Actions are the polkit action ids compared with action.id.
	Actions []string
	// Yes counts the `polkit.Result.YES` returns; the rule has one.
	Yes int
	// UnitFilter and VerbFilter say the YES is conditioned on the arrays.
	UnitFilter, VerbFilter bool
	// Or is true when the rule has an alternative (||) anywhere: a grant is a chain of
	// conditions that must all hold.
	Or bool
	// DefaultNo is true when the rule ends by refusing everything it did not grant.
	DefaultNo bool
}

var (
	reArray  = regexp.MustCompile(`var\s+(\w+)\s*=\s*\[([^\]]*)\]`)
	reStr    = regexp.MustCompile(`"([^"]*)"`)
	reUser   = regexp.MustCompile(`subject\.user\s*!==\s*"([^"]*)"`)
	reAction = regexp.MustCompile(`action\.id\s*===\s*"([^"]*)"`)
)

// ParsePolkit reads the rule text.
func ParsePolkit(text string) Polkit {
	var p Polkit
	var noComments []string
	for _, l := range strings.Split(text, "\n") {
		if i := strings.Index(l, "//"); i >= 0 {
			l = l[:i]
		}
		noComments = append(noComments, l)
	}
	t := strings.Join(noComments, "\n")
	if m := reUser.FindStringSubmatch(t); m != nil {
		p.User = m[1]
	}
	for _, m := range reArray.FindAllStringSubmatch(t, -1) {
		var vals []string
		for _, s := range reStr.FindAllStringSubmatch(m[2], -1) {
			vals = append(vals, s[1])
		}
		switch m[1] {
		case "units":
			p.Units = vals
		case "verbs":
			p.Verbs = vals
		}
	}
	for _, m := range reAction.FindAllStringSubmatch(t, -1) {
		p.Actions = append(p.Actions, m[1])
	}
	p.Yes = strings.Count(t, "polkit.Result.YES")
	p.Or = strings.Contains(t, "||")
	p.UnitFilter = strings.Contains(t, "units.indexOf(action.lookup(\"unit\"))")
	p.VerbFilter = strings.Contains(t, "verbs.indexOf(action.lookup(\"verb\"))")
	trim := strings.TrimSpace(t)
	p.DefaultNo = strings.Contains(trim, "return polkit.Result.NO;\n});") || strings.HasSuffix(strings.Join(strings.Fields(trim), " "), "return polkit.Result.NO; });")
	return p
}

// Account lists.
type Accounts struct {
	Groups  []string
	Users   map[string]User
	Members map[string][]string // group -> supplementary members
}

// User is a line `user NAME PRIMARY HOME`.
type User struct{ Name, Primary, Home string }

// ParseAccounts reads accounts.conf.
func ParseAccounts(text string) (Accounts, error) {
	a := Accounts{Users: map[string]User{}, Members: map[string][]string{}}
	for _, f := range lines(text) {
		switch f[0] {
		case "group":
			if len(f) != 2 {
				return a, fmt.Errorf("accounts: bad group line %q", strings.Join(f, " "))
			}
			a.Groups = append(a.Groups, f[1])
		case "user":
			if len(f) != 4 {
				return a, fmt.Errorf("accounts: bad user line %q", strings.Join(f, " "))
			}
			a.Users[f[1]] = User{f[1], f[2], f[3]}
		case "member":
			if len(f) != 3 {
				return a, fmt.Errorf("accounts: bad member line %q", strings.Join(f, " "))
			}
			a.Members[f[2]] = append(a.Members[f[2]], f[1])
		default:
			return a, fmt.Errorf("accounts: unknown line %q", f[0])
		}
	}
	return a, nil
}

// Dir is a line of dirs.conf.
type Dir struct {
	Path, Owner, Group, Mode string
}

// ParseDirs reads dirs.conf.
func ParseDirs(text string) ([]Dir, error) {
	var out []Dir
	for _, f := range lines(text) {
		if len(f) != 4 {
			return nil, fmt.Errorf("dirs: bad line %q", strings.Join(f, " "))
		}
		out = append(out, Dir{f[0], f[1], f[2], f[3]})
	}
	return out, nil
}

// File is a line of files.conf.
type File struct{ Src, Dest, Mode string }

// ParseFiles reads files.conf.
func ParseFiles(text string) ([]File, error) {
	var out []File
	for _, f := range lines(text) {
		if len(f) != 3 {
			return nil, fmt.Errorf("files: bad line %q", strings.Join(f, " "))
		}
		out = append(out, File{f[0], f[1], f[2]})
	}
	return out, nil
}

func lines(text string) [][]string {
	var out [][]string
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || l[0] == '#' {
			continue
		}
		out = append(out, strings.Fields(l))
	}
	return out
}

// DNSMemoryMax is the memory ceiling of ctrlz-dns, a share of the host's memory.
const DNSMemoryMax = "75%"

// The soft limit of its collector must leave this many points of the host's memory below the
// ceiling: the collector does not count socket buffers or mapped tables, and the ceiling does.
const dnsMemoryMargin = 10

// What 7.1 fixes, in one place. A change here is a change of the design.
var (
	unitNames = []string{"ctrlz-dns", "ctrlz-agent", "ctrlz-proxy", "ctrlz-unbound", "ctrlz-unbound-free", "ctrlz-block", "ctrlz-xrayctl", "ctrlz-xray@"}
	// AgentUnits are the units the agent may start, stop and restart: the two Xray
	// slots are among them (p4b-proxy 7.6), the units of the other P4b roles are not.
	AgentUnits = []string{"chrony.service", "ctrlz-dns.service", "ctrlz-unbound-free.service", "ctrlz-unbound.service", "ctrlz-xray@a.service", "ctrlz-xray@b.service"}
	// AgentVerbs are the verbs it may use on them.
	AgentVerbs = []string{"restart", "start", "stop"}
	// DNSWritable are the dns unit's ReadWritePaths: its socket directory and the two
	// directories it adds spool files to.
	DNSWritable = []string{"/run/ctrlz-link", "/var/lib/ctrlz/spool/log", "/var/lib/ctrlz/spool/cnt"}
	// dnsDiskLimits keep a dns that was taken over from filling the state disk outside the
	// spool caps (no other writable place on it, no directory, no reserved blocks through
	// either system call, no large file) and from leaving memory behind it that no ceiling
	// counts. Each is one value, so that no second line can take it back.
	dnsDiskLimits = [][2]string{
		{"InaccessiblePaths", "/tmp /var/tmp /dev/shm -/dev/mqueue"},
		{"PrivateIPC", "yes"},
		{"SystemCallFilter", "~mkdir mkdirat fallocate ioctl io_uring_setup"},
		{"SystemCallErrorNumber", "EPERM"},
		{"LimitFSIZE", "8M"},
	}
	// noSwapUnits hold client addresses, queried names or keys in memory, and none of it may
	// be written to the disk.
	noSwapUnits = []string{"ctrlz-agent", "ctrlz-block", "ctrlz-dns", "ctrlz-proxy", "ctrlz-unbound", "ctrlz-unbound-free", "ctrlz-xrayctl", "ctrlz-xray@"}
	// xrayUnits are the units left out of the traceback rule. Their standard error goes to
	// null, which the rule requires of them in its place, and their settings belong to the
	// Xray work (p4b-proxy 7.5, 7.6).
	xrayUnits = map[string]bool{"ctrlz-xray@": true, "ctrlz-xrayctl": true}
	// AgentWritable are the agent unit's ReadWritePaths.
	AgentWritable = []string{"/etc/ctrlz/chrony", "/etc/ctrlz/unbound", "/etc/ctrlz/xray", "/var/lib/ctrlz"}
	// runDirs are the run directories of P4b (p4b-proxy 3.3): owner, group, mode.
	runDirs = map[string][3]string{
		"/run/ctrlz-link":    {"ctrlz-dns", "ctrlz-link", "0750"},
		"/run/ctrlz-block":   {"ctrlz-block", "ctrlz-link", "2711"},
		"/run/ctrlz-xrayctl": {"ctrlz-xray", "ctrlz-xrayctl", "2750"},
		"/run/ctrlz-xray-a":  {"ctrlz-xray", "ctrlz-xray", "0700"},
		"/run/ctrlz-xray-b":  {"ctrlz-xray", "ctrlz-xray", "0700"},
	}
	// ctrlzMembers are the only members of group ctrlz.
	ctrlzMembers = []string{"ctrlz-agent", "ctrlz-dns"}
	// groupShared are the directories of /var/lib/ctrlz that dns reads: group ctrlz and setgid.
	groupShared = []string{"/var/lib/ctrlz", "/var/lib/ctrlz/blobs", "/var/lib/ctrlz/image", "/var/lib/ctrlz/config", "/var/lib/ctrlz/catalog"}
	// installInputs are packaging files that are not copied by files.conf.
	installInputs = map[string]bool{
		"accounts.conf": true, "dirs.conf": true, "files.conf": true,
		"install/node.sh": true, "install/apply.sh": true, "install/apply-debs.sh": true,
	}
)

func sameSet(a, b []string) bool {
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	return strings.Join(x, "\x00") == strings.Join(y, "\x00")
}

// Check reads the packaging directory at root and returns every failed rule.
func Check(root string) []Finding {
	var out []Finding
	bad := func(format string, a ...any) { out = append(out, Finding(fmt.Sprintf(format, a...))) }
	read := func(rel string) string {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			bad("%s: %v", rel, err)
			return ""
		}
		return string(b)
	}

	acc, err := ParseAccounts(read("accounts.conf"))
	if err != nil {
		bad("%v", err)
	}
	dirs, err := ParseDirs(read("dirs.conf"))
	if err != nil {
		bad("%v", err)
	}
	files, err := ParseFiles(read("files.conf"))
	if err != nil {
		bad("%v", err)
	}

	checkAccounts(acc, bad)
	checkDirs(dirs, acc, bad)
	checkFiles(root, files, bad)

	units := map[string]Unit{}
	for _, n := range unitNames {
		units[n] = ParseUnit(read("systemd/" + n + ".service"))
	}
	checkUnits(units, acc, dirs, bad)
	checkBinds(units, dirs, bad)
	checkUpgradeUnits(read("systemd/ctrlz-upgrade.path"), read("systemd/ctrlz-upgrade.service"), dirs, bad)
	checkTmpfiles(read("tmpfiles/ctrlz.conf"), acc, bad)
	checkPolkit(ParsePolkit(read("polkit/50-ctrlz-agent.rules")), bad)
	checkHost(read("coredump/ctrlz.conf"), read("sysctl/60-ctrlz.conf"), read("chrony/chrony.conf"), bad)
	checkApparmor("unbound", read("apparmor/local-usr.sbin.unbound"), apparmorPaths, bad)
	checkApparmor("chronyd", read("apparmor/local-usr.sbin.chronyd"), apparmorChronyPaths, bad)
	checkScripts(read("install/node.sh"), read("install/apply.sh"), bad)
	checkDebsScript(read("install/apply-debs.sh"), bad)
	return out
}

func checkAccounts(a Accounts, bad func(string, ...any)) {
	if !sameSet(a.Members["ctrlz"], ctrlzMembers) {
		bad("group ctrlz has members %v, want exactly %v", a.Members["ctrlz"], ctrlzMembers)
	}
	// The group of proxy.sock (3.3): block is not in it, for it would reach the link
	// socket; its serve.sock gets the group from the setgid directory.
	if !sameSet(a.Members["ctrlz-link"], []string{"ctrlz-dns", "ctrlz-proxy"}) {
		bad("group ctrlz-link has members %v, want exactly ctrlz-dns and ctrlz-proxy", a.Members["ctrlz-link"])
	}
	// The group of ctl.sock: the Xray slots run as the account that serves it, and a
	// membership would give every slot a group that is meant for the agent alone.
	if !sameSet(a.Members["ctrlz-xrayctl"], []string{"ctrlz-agent"}) {
		bad("group ctrlz-xrayctl has members %v, want exactly ctrlz-agent", a.Members["ctrlz-xrayctl"])
	}
	have := map[string]bool{}
	for _, g := range a.Groups {
		have[g] = true
	}
	own := map[string]string{}
	for n, u := range a.Users {
		if !have[u.Primary] {
			bad("user %s: primary group %s is not declared", n, u.Primary)
		}
		if u.Primary == "ctrlz" {
			bad("user %s has group ctrlz as its primary group; it is for the two members only", n)
		}
		if prev, dup := own[u.Primary]; dup {
			bad("users %s and %s share the primary group %s", prev, n, u.Primary)
		}
		own[u.Primary] = n
		if strings.Contains(u.Home, " ") {
			bad("user %s: bad home", n)
		}
	}
	// ctrlz-proxy and the Unbound users have groups of their own (R16): none of
	// them may be in ctrlz, or in the other Unbound's group.
	for g, ms := range a.Members {
		for _, m := range ms {
			if _, ok := a.Users[m]; !ok {
				bad("member %s of %s is not a declared user", m, g)
			}
			if g == "ctrlz" && (m == "ctrlz-proxy" || strings.HasPrefix(m, "ctrlz-unbound")) {
				bad("%s must not be in group ctrlz", m)
			}
		}
	}
	for _, g := range []string{"ctrlz-unbound", "ctrlz-unbound-free"} {
		if !sameSet(a.Members[g], []string{"ctrlz-agent"}) {
			bad("group %s has members %v, want only ctrlz-agent (its control socket)", g, a.Members[g])
		}
	}
}

func checkDirs(dirs []Dir, a Accounts, bad func(string, ...any)) {
	by := map[string]Dir{}
	for _, d := range dirs {
		by[d.Path] = d
		if _, ok := a.Users[d.Owner]; !ok && d.Owner != "root" {
			bad("directory %s: owner %s is not a declared user", d.Path, d.Owner)
		}
		if len(d.Mode) != 4 || strings.ContainsAny(d.Mode, "89") {
			bad("directory %s: mode %s", d.Path, d.Mode)
			continue
		}
		if d.Mode[3] != '0' && d.Mode[3] != '5' {
			bad("directory %s: mode %s is open to others", d.Path, d.Mode)
		}
	}
	for _, p := range groupShared {
		d, ok := by[p]
		if !ok {
			bad("directory %s is missing", p)
			continue
		}
		if d.Group != "ctrlz" || d.Mode[0] != '2' {
			bad("directory %s: want group ctrlz and setgid, have %s %s", p, d.Group, d.Mode)
		}
	}
	for _, p := range []string{"/var/lib/ctrlz/keys", "/var/lib/ctrlz/state"} {
		if d, ok := by[p]; !ok || d.Mode != "0700" {
			bad("directory %s must exist and be 0700", p)
		}
	}
	// The bundles directory is passable and not readable by the group: dns reaches bundles/geoip
	// through it, and no other kind of bundle is listed or read by anything but the agent and root.
	for p, mode := range map[string]string{"/var/lib/ctrlz/bundles": "2710", "/var/lib/ctrlz/bundles/geoip": "2750"} {
		if d, ok := by[p]; !ok || d.Mode != mode || d.Owner != "ctrlz-agent" || d.Group != "ctrlz" {
			bad("directory %s must exist, owned by ctrlz-agent:ctrlz, mode %s", p, mode)
		}
	}
	for _, p := range AgentWritable {
		d, ok := by[p]
		if !ok || d.Owner != "ctrlz-agent" {
			bad("the agent's writable path %s must be made and owned by ctrlz-agent", p)
		}
	}
}

func checkFiles(root string, files []File, bad func(string, ...any)) {
	listed := map[string]bool{}
	for _, f := range files {
		listed[f.Src] = true
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(f.Src))); err != nil {
			bad("files.conf names %s, which does not exist", f.Src)
		}
		if f.Mode != "0644" && f.Mode != "0755" {
			bad("files.conf: %s has the mode %s", f.Dest, f.Mode)
		}
		if !strings.HasPrefix(f.Dest, "/etc/") {
			bad("files.conf: %s is outside /etc", f.Dest)
		}
	}
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if !listed[rel] && !installInputs[rel] {
			bad("packaging/%s is in no list: it would never be installed", rel)
		}
		return nil
	})
}

func checkUnits(units map[string]Unit, acc Accounts, dirs []Dir, bad func(string, ...any)) {
	for name, u := range units {
		one := func(key string) string {
			v, ok := u.One(key)
			if !ok {
				bad("%s: %s is set more than once", name, key)
			}
			return v
		}
		if one("Service.LimitCORE") != "0" {
			bad("%s: LimitCORE must be 0", name)
		}
		if one("Service.NoNewPrivileges") != "yes" {
			bad("%s: NoNewPrivileges must be yes", name)
		}
		if one("Service.ProtectSystem") != "strict" {
			bad("%s: ProtectSystem must be strict", name)
		}
		if one("Service.PrivateTmp") != "yes" {
			bad("%s: PrivateTmp must be yes", name)
		}
		user := one("Service.User")
		if _, ok := acc.Users[user]; !ok {
			bad("%s: User=%s is not a declared user", name, user)
		}
		if exec := one("Service.ExecStart"); strings.HasPrefix(exec, "+") || strings.HasPrefix(exec, "!") || strings.HasPrefix(exec, "-") {
			bad("%s: ExecStart has a privilege prefix", name)
		}
		for _, k := range []string{"Service.ExecStartPre", "Service.ExecStartPost", "Service.ExecStop", "Service.ExecReload", "Service.PermissionsStartOnly"} {
			if len(u[k]) > 0 {
				bad("%s: %s is not part of the design", name, k)
			}
		}
		if g := one("Service.Group"); g == "" {
			bad("%s: Group must be set", name)
		}
		if len(u.Words("Service.SupplementaryGroups")) > 0 {
			bad("%s: groups come from accounts.conf, not SupplementaryGroups", name)
		}
		if strings.HasPrefix(one("Service.ExecStart"), nodeBinary+" ") {
			checkQuietCrash(name, u, bad)
			if !xrayUnits[name] {
				checkQuietStderr(name, u, bad)
			}
		}
	}

	for _, n := range noSwapUnits {
		if v, _ := units[n].One("Service.MemorySwapMax"); v != "0" {
			bad("%s: MemorySwapMax is %q, want 0", n, v)
		}
	}

	dns := units["ctrlz-dns"]
	if v, _ := dns.One("Service.User"); v != "ctrlz-dns" {
		bad("ctrlz-dns runs as %q", v)
	}
	if !sameSet(dns.Words("Service.CapabilityBoundingSet"), []string{"CAP_NET_BIND_SERVICE"}) || !sameSet(dns.Words("Service.AmbientCapabilities"), []string{"CAP_NET_BIND_SERVICE"}) {
		bad("ctrlz-dns: capabilities must be CAP_NET_BIND_SERVICE only")
	}
	if !sameSet(dns.Words("Service.ReadWritePaths"), DNSWritable) {
		bad("ctrlz-dns writes nowhere on disk but its socket directory and the two spool directories, %v", DNSWritable)
	}
	// The spool directories are the agent's, shared by group: dns adds files and cannot replace
	// a directory (p5-analytics 4.4).
	for _, l := range dnsDiskLimits {
		if v, _ := dns.One("Service." + l[0]); v != l[1] {
			bad("ctrlz-dns: %s is %q, want %q", l[0], v, l[1])
		}
	}
	// A ceiling as a share of the host, not a number: it stops a runaway heap on a node of any
	// size, and grows with the clients a larger node is given (p4-nodes 7.1).
	if v, _ := dns.One("Service.MemoryMax"); v != DNSMemoryMax {
		bad("ctrlz-dns: MemoryMax is %q, want %s", v, DNSMemoryMax)
	}
	for _, p := range []string{"/var/lib/ctrlz/spool/log", "/var/lib/ctrlz/spool/cnt"} {
		if d := dirOf(dirs, p); d.Owner != "ctrlz-agent" || d.Group != "ctrlz" || d.Mode != "2770" {
			bad("directory %s must be ctrlz-agent ctrlz 2770, have %+v", p, d)
		}
	}
	if d := dirOf(dirs, "/var/lib/ctrlz/spool/bad"); d.Owner != "ctrlz-agent" || d.Mode != "0700" {
		bad("directory /var/lib/ctrlz/spool/bad must be owned by ctrlz-agent and 0700, have %+v", d)
	}

	agent := units["ctrlz-agent"]
	if v, _ := agent.One("Service.User"); v != "ctrlz-agent" {
		bad("ctrlz-agent runs as %q", v)
	}
	if g, _ := agent.One("Service.Group"); g != "ctrlz" {
		bad("ctrlz-agent runs in group %q, want ctrlz (it owns /run/ctrlz)", g)
	}
	if !sameSet(agent.Words("Service.CapabilityBoundingSet"), []string{"CAP_NET_ADMIN"}) || !sameSet(agent.Words("Service.AmbientCapabilities"), []string{"CAP_NET_ADMIN"}) {
		bad("ctrlz-agent: capabilities must be CAP_NET_ADMIN only")
	}
	if !sameSet(agent.Words("Service.ReadWritePaths"), AgentWritable) {
		bad("ctrlz-agent: ReadWritePaths is %v, want exactly %v", agent.Words("Service.ReadWritePaths"), AgentWritable)
	}
	for _, k := range []string{"Service.ReadOnlyPaths", "Service.InaccessiblePaths", "Service.BindPaths", "Service.BindReadOnlyPaths", "Service.TemporaryFileSystem"} {
		if len(agent[k]) > 0 {
			bad("ctrlz-agent: %s changes the sandbox of 7.1", k)
		}
	}
	// The agent reads /proc/<pid>/stat of the Unbound users and /proc/stat to see that a unit
	// runs old code or was restarted past it. Hiding either fails silently: it leaves such a
	// host alone, and the reported version goes stale.
	if v, _ := agent.One("Service.ProtectProc"); v != "" && v != "default" {
		bad("ctrlz-agent: ProtectProc=%s hides the Unbound processes from the agent", v)
	}
	if v, _ := agent.One("Service.ProcSubset"); v != "" && v != "all" {
		bad("ctrlz-agent: ProcSubset=%s hides /proc/stat from the agent", v)
	}
	if v, _ := agent.One("Service.RestrictSUIDSGID"); v == "yes" {
		bad("ctrlz-agent: RestrictSUIDSGID=yes makes the store's chmod of a setgid directory fail with EPERM, so the agent would never start")
	}
	if len(agent["Service.AmbientCapabilities"]) == 0 {
		bad("ctrlz-agent: no ambient capability, so its nft child has none")
	}

	for _, n := range []string{"ctrlz-unbound", "ctrlz-unbound-free"} {
		u := units[n]
		if v, _ := u.One("Service.Restart"); v != "no" {
			bad("%s: Restart must be no (the agent supervises, after its start checks)", n)
		}
		if v, _ := u.One("Service.StandardOutput"); v != "null" {
			bad("%s: StandardOutput must be null", n)
		}
		// Standard error goes to the journal so a failed start shows its cause (IF-r1-1,
		// SC 5.2a). That is only acceptable while Unbound writes no query: unboundLogging
		// below pins the settings that make it so.
		if v, _ := u.One("Service.StandardError"); v != "journal" {
			bad("%s: StandardError must be journal (SC 5.2a, IF-r1-1)", n)
		}
		// Unbound 1.19 lists the interfaces with getifaddrs at start, which opens an
		// AF_NETLINK socket. Without it both units died every 10 s with "Address family
		// not supported by protocol" (first real install, 2026-11-29), and the null stderr
		// of SC 5.2a hid the reason. No other family is wanted: the agent's nft child has
		// its own unit, and Unbound needs only these four.
		if !sameSet(u.Words("Service.RestrictAddressFamilies"), []string{"AF_INET", "AF_INET6", "AF_UNIX", "AF_NETLINK"}) {
			bad("%s: RestrictAddressFamilies must be AF_INET AF_INET6 AF_UNIX AF_NETLINK (getifaddrs needs AF_NETLINK)", n)
		}
		if len(u.Words("Service.CapabilityBoundingSet")) != 0 || len(u["Service.AmbientCapabilities"]) != 0 {
			bad("%s: no capability", n)
		}
		if len(u["Install.WantedBy"]) != 0 {
			bad("%s: must not be enabled; only the agent starts it", n)
		}
		if _, ok := u["Service.RuntimeDirectory"]; !ok {
			bad("%s: no RuntimeDirectory for pid and control.sock", n)
		}
	}
	unboundLogging(bad)
	if v, _ := units["ctrlz-unbound"].One("Service.User"); v != "ctrlz-unbound" {
		bad("ctrlz-unbound runs as %q", v)
	}
	free := units["ctrlz-unbound-free"]
	if v, _ := free.One("Service.User"); v != "ctrlz-unbound-free" {
		bad("ctrlz-unbound-free runs as %q", v)
	}
	if v, _ := free.One("Service.MemoryMax"); v == "" {
		bad("ctrlz-unbound-free: MemoryMax is required")
	}
	if len(free["Service.CPUQuota"]) != 0 {
		bad("ctrlz-unbound-free: CPUQuota is per CPU; the install writes the host's share to a drop-in")
	}
	for _, n := range []string{"ctrlz-unbound", "ctrlz-unbound-free"} {
		ex, _ := units[n].One("Service.ExecStart")
		conf := map[string]string{"ctrlz-unbound": "identified.conf", "ctrlz-unbound-free": "free.conf"}[n]
		if ex != "/usr/sbin/unbound -d -c /etc/ctrlz/unbound/"+conf {
			bad("%s: ExecStart is %q", n, ex)
		}
	}
	proxy := units["ctrlz-proxy"]
	if v, _ := proxy.One("Service.User"); v != "ctrlz-proxy" {
		bad("ctrlz-proxy runs as %q", v)
	}
	if g, _ := proxy.One("Service.Group"); g != "ctrlz-proxy" {
		bad("ctrlz-proxy must have a group of its own, has %q", g)
	}
	for _, n := range []string{"ctrlz-unbound", "ctrlz-unbound-free"} {
		if g, _ := units[n].One("Service.Group"); g != n {
			bad("%s must run in a group of its own, has %q", n, g)
		}
	}
	checkP4bUnits(units, bad)
	// The ReadWritePaths of the agent must be directories the install makes.
	made := map[string]bool{}
	for _, d := range dirs {
		made[d.Path] = true
	}
	for _, p := range agent.Words("Service.ReadWritePaths") {
		if !made[p] {
			bad("ReadWritePaths %s is not made by dirs.conf; the unit would not start", p)
		}
	}
}

// nodeBinary is the Go program every service of ours runs.
const nodeBinary = "/usr/local/bin/ctrlz-node"

// quietCrash is the assignment every Go service carries. With it an unrecovered panic prints
// its value and no goroutine; without it the output gets the argument words of each frame,
// which hold client addresses and the first bytes of queried names (SC 5.2a, No trace). It is
// the second wall (checkQuietStderr is the first), and it does not quiet a fatal error of the
// runtime itself.
const quietCrash = "GOTRACEBACK=none"

// checkQuietCrash holds one Go unit to quietCrash: given, to nothing else, and with no other
// line that could take it away. EnvironmentFile overrides Environment, and
// UnsetEnvironment removes from it.
func checkQuietCrash(name string, u Unit, bad func(string, ...any)) {
	if xrayUnits[name] {
		if v, _ := u.One("Service.StandardError"); v != "null" {
			bad("%s: StandardError must be null while the unit is left out of %s", name, quietCrash)
		}
		return
	}
	var given []string
	for _, w := range u.Words("Service.Environment") {
		if w = strings.Trim(w, `"'`); strings.HasPrefix(w, "GOTRACEBACK=") {
			given = append(given, w)
		}
	}
	if len(given) != 1 || given[0] != quietCrash {
		bad("%s: Environment must give %s, once and to nothing else; it gives %q", name, quietCrash, given)
	}
	for _, k := range []string{"Service.EnvironmentFile", "Service.UnsetEnvironment"} {
		if len(u[k]) > 0 {
			bad("%s: %s could take %s away", name, k, quietCrash)
		}
	}
}

// checkQuietStderr holds a service that sees clients to the first wall: the runtime writes panic
// values, tracebacks and fatal errors to standard error, and prints every goroutine for a fatal
// error of its own whatever quietCrash says, so none of it may reach the journal. The node's own
// lines go to standard output, which must therefore stay.
func checkQuietStderr(name string, u Unit, bad func(string, ...any)) {
	if v, _ := u.One("Service.StandardError"); v != "null" {
		bad("%s: StandardError is %q, want null", name, v)
	}
	if v, _ := u.One("Service.StandardOutput"); v != "journal" {
		bad("%s: StandardOutput is %q, want journal", name, v)
	}
}

func checkPolkit(p Polkit, bad func(string, ...any)) {
	if p.User != "ctrlz-agent" {
		bad("polkit: the rule is for user %q, want ctrlz-agent", p.User)
	}
	if !sameSet(p.Units, AgentUnits) {
		bad("polkit: units are %v, want exactly %v", p.Units, AgentUnits)
	}
	if !sameSet(p.Verbs, AgentVerbs) {
		bad("polkit: verbs are %v, want exactly %v", p.Verbs, AgentVerbs)
	}
	if !sameSet(p.Actions, []string{"org.freedesktop.systemd1.manage-units"}) {
		bad("polkit: actions are %v, want only manage-units", p.Actions)
	}
	if p.Yes != 1 {
		bad("polkit: the rule grants in %d places, want 1", p.Yes)
	}
	if !p.UnitFilter || !p.VerbFilter || p.Or {
		bad("polkit: the grant is not conditioned on the unit and the verb")
	}
	if !p.DefaultNo {
		bad("polkit: the rule does not refuse everything else for the agent")
	}
}

var reSysctlRange = regexp.MustCompile(`(?m)^net\.ipv4\.ip_local_port_range\s*=\s*10240\s+39999\s*$`)
var reSyncookies = regexp.MustCompile(`(?m)^net\.ipv4\.tcp_syncookies\s*=\s*[12]\s*$`)
var reBuf = regexp.MustCompile(`(?m)^net\.core\.(rmem_max|wmem_max)\s*=\s*(\d+)\s*$`)

// The agent accepts a plain pattern or systemd-coredump's pipe; apport's pipe (the stock
// Ubuntu Server value) keeps both Unbound units from starting, so the install must set one.
var reCorePattern = regexp.MustCompile(`(?m)^kernel\.core_pattern\s*=\s*\|/usr/lib/systemd/systemd-coredump(\s.*)?$`)

func checkHost(coredump, sysctl, chrony string, bad func(string, ...any)) {
	u := ParseUnit(coredump)
	if v, _ := u.One("Coredump.Storage"); v != "none" {
		bad("coredump drop-in: Storage must be none")
	}
	if v, _ := u.One("Coredump.ProcessSizeMax"); v != "0" {
		bad("coredump drop-in: ProcessSizeMax must be 0")
	}
	if !reSysctlRange.MatchString(sysctl) {
		bad("sysctl: net.ipv4.ip_local_port_range must be 10240 39999")
	}
	if !reSyncookies.MatchString(sysctl) {
		bad("sysctl: net.ipv4.tcp_syncookies must be 1 (T-017)")
	}
	seen := 0
	for _, m := range reBuf.FindAllStringSubmatch(sysctl, -1) {
		seen++
		var n int
		fmt.Sscan(m[2], &n)
		if n < 7_500_000 {
			bad("sysctl: %s is %d, quic-go wants about 7.5 MB", m[1], n)
		}
	}
	if seen != 2 {
		bad("sysctl: rmem_max and wmem_max must both be set")
	}
	if !reCorePattern.MatchString(sysctl) {
		bad("sysctl: kernel.core_pattern must be the systemd-coredump pipe (apport's pipe stops both Unbound units)")
	}
	if !regexp.MustCompile(`(?m)^-?net\.netfilter\.nf_conntrack_max\s*=\s*524288\s*$`).MatchString(sysctl) {
		bad("sysctl: nf_conntrack_max must be 524288 (p4b-proxy 5.5)")
	}
	for _, k := range p4bSysctl {
		re := `(?m)^-?` + regexp.QuoteMeta(k[0]) + `\s*=\s*` + strings.ReplaceAll(regexp.QuoteMeta(k[1]), " ", `\s+`) + `\s*$`
		if !regexp.MustCompile(re).MatchString(sysctl) {
			bad("sysctl: %s must be %s (p4b-proxy 5.5)", k[0], k[1])
		}
	}
	// chronyd parses chrony.conf as root and the agent writes into the sourcedir, so
	// everything that is not a source line must be fixed here (R16) and the agent's
	// directory must be read as a sourcedir, never as a confdir or an include.
	hasSourcedir, hasUser, hasNoSys, hasCerts := false, false, false, false
	for _, f := range lines(chrony) {
		switch f[0] {
		case "sourcedir":
			hasSourcedir = len(f) == 2 && f[1] == "/etc/ctrlz/chrony"
		case "user":
			hasUser = len(f) == 2 && f[1] == "_chrony"
		case "nosystemcert":
			hasNoSys = len(f) == 1
		case "ntstrustedcerts":
			hasCerts = len(f) == 2 && f[1] == "/etc/ctrlz/chrony/node_ca.pem"
		case "confdir", "include", "pool", "server", "peer", "allow", "refclock":
			bad("chrony.conf holds %q; the panel is the only source and the agent writes it as a sourcedir file", f[0])
		}
	}
	if !hasSourcedir {
		bad("chrony.conf must say sourcedir /etc/ctrlz/chrony")
	}
	if !hasUser || !hasNoSys || !hasCerts {
		bad("chrony.conf must fix user _chrony, nosystemcert and ntstrustedcerts /etc/ctrlz/chrony/node_ca.pem itself, not leave them to the agent's directory")
	}
}

// checkScripts holds the greppable half of the install rules; the container test
// holds the rest by running the script.
var reDNSGoLimit = regexp.MustCompile(`(?m)^DNS_GOMEMLIMIT_PERCENT=([0-9]+)$`)

// checkDNSGoLimit holds apply.sh to writing GOMEMLIMIT for ctrlz-dns, below the unit's
// ceiling, in the drop-in that systemd reads with the unit.
func checkDNSGoLimit(apply string, bad func(string, ...any)) {
	var limit, ceiling int
	if m := reDNSGoLimit.FindStringSubmatch(apply); m != nil {
		fmt.Sscan(m[1], &limit)
	}
	fmt.Sscan(strings.TrimSuffix(DNSMemoryMax, "%"), &ceiling)
	if limit <= 0 || limit > ceiling-dnsMemoryMargin {
		bad("apply.sh: DNS_GOMEMLIMIT_PERCENT must be at least %d below MemoryMax=%s", dnsMemoryMargin, DNSMemoryMax)
	}
	for _, s := range []string{
		"\tput_dns_memory_limit\n",
		`Environment=GOMEMLIMIT=%sMiB`,
		"$((kb * DNS_GOMEMLIMIT_PERCENT / 100 / 1024))",
		">/etc/systemd/system/ctrlz-dns.service.d/10-limits.conf",
	} {
		if !strings.Contains(apply, s) {
			bad("apply.sh: the GOMEMLIMIT drop-in of ctrlz-dns is not written (%q is missing)", strings.TrimSpace(s))
		}
	}
}

func checkScripts(node, apply string, bad func(string, ...any)) {
	node, apply = code(node), code(apply)
	checkDNSGoLimit(apply, bad)
	if strings.Contains(node, "--token ") || strings.Contains(node, "--token=") {
		bad("node.sh takes the token on stdin only")
	}
	if !regexp.MustCompile(`-H\s+"?@`).MatchString(node) {
		bad("node.sh must hand the token to curl with -H @file")
	}
	if !strings.Contains(node, "--pinnedpubkey") {
		bad("node.sh must fetch under the pin")
	}
	// A cut connection is not a status code, so curl --retry skips it, and the hub door
	// cuts a source that opens over 10 connections a second. fetch must repeat curl exit
	// 7, 35, 52 and 56 itself (first real install, 2026-11-29).
	if !regexp.MustCompile(`(?m)^\s*7 \| [0-9 |]*\b35\b[0-9 |]*\b52\b[0-9 |]*\b56\b`).MatchString(node) {
		bad("node.sh: fetch must repeat a cut connection (curl exit 7, 35, 52 and 56) itself, because curl --retry does not")
	}
	// p6-ops 9.6: the same two refusals and the same step as the Panel's server.sh. The
	// functions are run by internal/pkgcheck hoststeps_test.go; this holds that they are
	// called, on both resolver files, before a token is read, and only after a good install.
	if !strings.Contains(node, "--fleet-dns-ips) FLEET=$2 ;;") {
		bad("node.sh must take --fleet-dns-ips (p6-ops 9.6)")
	}
	if !strings.Contains(node, "\ncheck_resolver /run/systemd/resolve/resolv.conf /etc/resolv.conf\n") {
		bad("node.sh must refuse a host resolver that names the node or the fleet, on both resolver files (p6-ops 9.6)")
	} else if strings.Index(node, "\ncheck_resolver /run") > strings.Index(node, "mktemp -d /run/ctrlz-install") {
		bad("node.sh: the resolver refusal must come before the token directory is made")
	}
	// No pathname expansion in node.sh, as in server.sh: the resolver file lines are data, and a
	// star must not be matched against the working directory of the root caller.
	if i := strings.Index(node, "\nset -f\n"); i < 0 || i > strings.Index(node, "\ncheck_resolver /run") {
		bad("node.sh must turn pathname expansion off (set -f) before the resolver check (p6-ops 9.6)")
	}
	// A failed apply.sh is returned as it is and turns nothing off.
	if i := strings.Index(node, "\n[ \"$_rc\" -eq 0 ] || exit \"$_rc\"\n"); i < 0 || i > strings.Index(node, "\nstop_host_downloads /lib") {
		bad("node.sh: a failed apply.sh must end the script before the host downloads are turned off (p6-ops 9.6)")
	}
	if !strings.Contains(node, "\nstop_host_downloads /lib/systemd/system /usr/lib/systemd/system /etc/systemd/system\n") {
		bad("node.sh must turn off the host's own downloads after a good install (p6-ops 9.6)")
	} else if strings.Index(node, "\nstop_host_downloads /lib") < strings.Index(node, "apply.sh\" install") {
		bad("node.sh: the host's own downloads are turned off before the install ran")
	}
	for _, u := range []string{"apt-daily.timer", "apt-daily.service", "apt-daily-upgrade.timer", "apt-daily-upgrade.service", "motd-news.timer", "motd-news.service", "esm-cache.service", "apt-news.service", "update-notifier-motd.timer", "update-notifier-motd.service", "fwupd-refresh.timer", "fwupd-refresh.service", "update-notifier-download.timer", "update-notifier-download.service", "snap refresh --hold"} {
		if !strings.Contains(node, u) {
			bad("node.sh must turn off %s (p6-ops 9.6)", u)
		}
	}
	for _, s := range []string{"Dir::Etc::sourcelist=/dev/null", "Dir::Etc::sourceparts=/dev/null"} {
		if !strings.Contains(apply, s) {
			bad("apply.sh: apt must run with the network sources off (%s missing)", s)
		}
	}
	// The install must not leave a node down when it fails and must not let a package
	// start a service (the container test runs these paths).
	for _, s := range []string{"trap cleanup EXIT", "\n\thold_services\n", "\n\tput_chrony_conf\n"} {
		if !strings.Contains(apply, s) {
			bad("apply.sh: %q is missing (failure restore, no service starts or distribution chrony during apt)", strings.TrimSpace(s))
		}
	}
	// The dry run and the real run both wait for the dpkg lock, and the real run takes
	// systemd-timesyncd out in the transaction that installs chrony (r5-1, r5-3, r5-8).
	checkRollbackMode(apply, bad)
	// apt-get check waits for the lock too and must not stand in for either of the two.
	if strings.Count(apply, "-o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300") < 2 {
		bad("apply.sh: the dry run and the real apt run must both wait for the dpkg lock (DPkg::Lock::Timeout=300)")
	}
	if strings.Count(apply, "install $NAMED \"$@\"") < 2 {
		bad("apply.sh: the dry run and the real apt run must name the same package beside the files")
	}
	if !strings.Contains(apply, "set -- \"$@\" systemd-timesyncd-\n") {
		bad("apply.sh: systemd-timesyncd must be removed inside the apt transaction that installs chrony")
	}
	// A host one Python update behind the bundle resolves only without the packages it holds and the node does not own.
	if strings.Count(apply, "dry_run \"$@\"") < 2 || !strings.Contains(apply, "! of_the_node \"$f\"") {
		bad("apply.sh: a set that does not resolve must be asked again without the host's own installed packages")
	}
	// Real apt refuses --no-download together with local .deb files, and a purge by
	// hand runs without the dpkg lock wait and cannot be undone: with no package
	// source, apt cannot find a purged package again.
	for _, s := range []string{"--no-download", "APT::Get::Remove=false", "dpkg --purge"} {
		if strings.Contains(apply, s) {
			bad("apply.sh must not use %q", s)
		}
	}
	for _, l := range strings.Split(apply, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "#") {
			continue
		}
		if strings.Contains(l, "apt-get update") || strings.Contains(l, "apt update") || strings.Contains(l, "curl ") || strings.Contains(l, "wget ") {
			bad("apply.sh reaches for the network or the package index: %q", l)
		}
	}
}

// checkDebsScript holds the greppable half of the rules of apply-debs.sh (p6-ops 7.3): apt reads no
// source and waits for the dpkg lock, a dry run may remove nothing, the services are held while
// packages of the Unbound kinds install, and the three packages and the floor are named. The
// container run of the script is on GitHub.
func checkDebsScript(debs string, bad func(string, ...any)) {
	debs = code(debs)
	for _, s := range []string{"Dir::Etc::sourcelist=/dev/null", "Dir::Etc::sourceparts=/dev/null", "APT::Get::AutomaticRemove=false", "APT::Get::Purge=false"} {
		if !strings.Contains(debs, s) {
			bad("apply-debs.sh: apt must run with the network sources off and nothing purged or removed on its own (%s missing)", s)
		}
	}
	// Each rule below names the line it is about: the script has other apt-get calls and printed
	// commands, which must not satisfy a rule for the dry run or the real run.
	if strings.Count(debs, "-o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300") < 2 {
		bad("apply-debs.sh: the dry run and the real apt run must both wait for the dpkg lock (DPkg::Lock::Timeout=300)")
	}
	if !strings.Contains(debs, "sim=$(dry_run \"$@\") || {") || !strings.Contains(debs, "DEBIAN_FRONTEND=noninteractive apt-get -s -y ") || !strings.Contains(debs, "would remove other packages") {
		bad("apply-debs.sh: a dry run that refuses a removal must come before the real run")
	}
	// apt refuses files alone on a host a cut run left broken, and takes an older kept set only with
	// its pins; a real run that differs from the dry run in either would fail after it was accepted.
	if strings.Count(debs, "$PIN_OPTS -o Dpkg::Options::=--force-confold") < 2 || strings.Count(debs, "install $NAMED \"$@\"") < 2 {
		bad("apply-debs.sh: the dry run and the real apt run must take the same pins and name the same package beside the files")
	}
	for _, s := range []string{"trap cleanup EXIT", "\n[ \"$MODE\" = os ] || hold_services\n", "--allow-downgrades", "UNBOUND_FLOOR='1.19.2-1ubuntu3.1'", "ROOT_TAG=38696", "NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1 $APT_SESSION apt-get -y --no-remove ", "--before", "HANDED", "apt-get check $APT_OPTS",
		// `os`: the release the set is built for and the architecture of its files are judged first,
		// only --repair changes an unfinished host, and its dpkg run cannot be cut by the terminal.
		"[ \"$4\" = --repair ] && [ \"$MODE\" = os ]", "[ \"$(os_field VERSION_ID)\" = 24.04 ]", "[ \"$arch\" = \"$HOSTARCH\" ]", "if [ -z \"$REPAIR\" ]; then",
		"$APT_SESSION dpkg --force-confold --configure -a >"} {
		if !strings.Contains(debs, s) {
			bad("apply-debs.sh: %q is missing", strings.TrimSpace(s))
		}
	}
	// needrestart only lists, in the real run and in the command an operator is told to run.
	for _, v := range strings.Split(debs, "NEEDRESTART_MODE=")[1:] {
		if !strings.HasPrefix(v, "l ") {
			bad("apply-debs.sh: NEEDRESTART_MODE must be l wherever it is set")
		}
	}
	// Nothing goes past apt's checks: neither a run nor a printed command unpacks a file with dpkg,
	// which looks at no dependency of the host, or forces dpkg past one.
	for _, s := range []string{"--no-download", "APT::Get::Remove=false", "dpkg --purge", "dpkg -i", "dpkg --install", "--unpack", "--auto-deconfigure", "--force-depends", "--force-all"} {
		if strings.Contains(debs, s) {
			bad("apply-debs.sh must not use %q", s)
		}
	}
	for _, l := range strings.Split(debs, "\n") {
		l = strings.TrimSpace(l)
		if strings.Contains(l, "apt-get update") || strings.Contains(l, "apt update") || strings.Contains(l, "curl ") || strings.Contains(l, "wget ") {
			bad("apply-debs.sh reaches for the network or the package index: %q", l)
		}
	}
}

// code drops the comment lines of a shell script, so a rule that looks for a
// construct is not satisfied by the comment that explains it.
func code(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// apparmorPaths are the only paths the local AppArmor additions may name: the two
// units' own directories, their two config files and the DNS root data. Anything
// wider would give the Unbound processes more of the host than 7.1 does.
var apparmorPaths = []string{
	"/etc/ctrlz/unbound/identified.conf", "/etc/ctrlz/unbound/free.conf", "/etc/ctrlz/unbound/root.zone",
	"/run/ctrlz-unbound/", "/run/ctrlz-unbound/**", "/run/ctrlz-unbound-free/", "/run/ctrlz-unbound-free/**",
	"/var/lib/ctrlz-unbound/", "/var/lib/ctrlz-unbound/**", "/var/lib/ctrlz-unbound-free/", "/var/lib/ctrlz-unbound-free/**",
	"/usr/share/dns/root.key", "/usr/share/dns/root.hints",
}

func checkApparmor(name, text string, want []string, bad func(string, ...any)) {
	var have []string
	for _, f := range lines(text) {
		if len(f) != 2 || !strings.HasSuffix(f[1], ",") {
			bad("apparmor %s: line %q is not `PATH PERMISSIONS,`", name, strings.Join(f, " "))
			continue
		}
		have = append(have, f[0])
		perms := strings.TrimSuffix(f[1], ",")
		if strings.Trim(perms, "rwk") != "" || strings.Contains(perms, "x") {
			bad("apparmor %s: %s has the permissions %s", name, f[0], perms)
		}
		if strings.HasPrefix(f[0], "/etc/ctrlz/") && perms != "r" || strings.HasPrefix(f[0], "/usr/share/dns/") && perms != "r" {
			bad("apparmor %s: %s must be read-only", name, f[0])
		}
	}
	if !sameSet(have, want) {
		bad("apparmor %s: the paths are %v, want exactly %v", name, have, want)
	}
}

// apparmorChronyPaths is the one directory chronyd reads from the node: the agent's
// time-source drop-in and the panel CA beside it, read-only.
var apparmorChronyPaths = []string{"/etc/ctrlz/chrony/", "/etc/ctrlz/chrony/**"}

// p4bSysctl are the keys of the table in p4b-proxy 5.5 (D31), other than the port range
// and nf_conntrack_max, which have their own checks. The agent's host check reads the
// same list (hostcheck.ProxySysctl); a test ties the two.
var p4bSysctl = [][2]string{
	{"net.core.netdev_max_backlog", "16384"},
	{"net.ipv4.tcp_tw_reuse", "1"},
	{"net.ipv4.tcp_rmem", "4096 131072 2097152"},
	{"net.ipv4.tcp_wmem", "4096 16384 2097152"},
	{"net.ipv4.tcp_notsent_lowat", "131072"},
	{"net.ipv4.tcp_mem", "786432 1048576 1572864"},
	{"net.netfilter.nf_conntrack_tcp_timeout_syn_sent", "10"},
	{"net.netfilter.nf_conntrack_tcp_timeout_last_ack", "10"},
	{"net.netfilter.nf_conntrack_tcp_timeout_fin_wait", "30"},
	{"net.netfilter.nf_conntrack_tcp_timeout_close_wait", "30"},
	{"net.netfilter.nf_conntrack_tcp_timeout_time_wait", "30"},
	{"net.netfilter.nf_conntrack_tcp_timeout_unacknowledged", "30"},
	{"net.netfilter.nf_conntrack_tcp_timeout_max_retrans", "30"},
}

// P4bSysctl is the same list for the agent's host check and for the test that ties it
// to the file.
func P4bSysctl() [][2]string { return append([][2]string(nil), p4bSysctl...) }

// checkP4bUnits holds what p4b-proxy 5.1, 5.4, 7.6 and 10.2 fix for the units of the
// proxy, the block page, the Xray control process and the Xray slots.
func checkP4bUnits(units map[string]Unit, bad func(string, ...any)) {
	val := func(name, key string) string {
		v, _ := units[name].One(key)
		return v
	}
	noCap := func(name string) {
		u := units[name]
		if len(u.Words("Service.CapabilityBoundingSet")) != 0 || len(u["Service.AmbientCapabilities"]) != 0 {
			bad("%s: no capability", name)
		}
	}
	proxy := units["ctrlz-proxy"]
	if !sameSet(proxy.Words("Service.CapabilityBoundingSet"), []string{"CAP_NET_BIND_SERVICE"}) || !sameSet(proxy.Words("Service.AmbientCapabilities"), []string{"CAP_NET_BIND_SERVICE"}) {
		bad("ctrlz-proxy: capabilities must be CAP_NET_BIND_SERVICE only")
	}
	for _, c := range [][3]string{
		{"ctrlz-proxy", "Service.LimitNOFILE", "524288"}, {"ctrlz-proxy", "Service.MemoryMax", "2G"}, {"ctrlz-proxy", "Service.OOMScoreAdjust", "500"},
		{"ctrlz-block", "Service.MemoryMax", "512M"}, {"ctrlz-block", "Service.OOMScoreAdjust", "500"},
		{"ctrlz-xrayctl", "Service.MemoryMax", "512M"}, {"ctrlz-xrayctl", "Service.TasksMax", "64"},
		{"ctrlz-xray@", "Service.MemoryMax", "5G"}, {"ctrlz-xray@", "Service.LimitNOFILE", "262144"}, {"ctrlz-xray@", "Service.OOMScoreAdjust", "500"},
		{"ctrlz-xray@", "Service.Restart", "always"}, {"ctrlz-xray@", "Service.TimeoutStopSec", "10"},
		{"ctrlz-dns", "Service.OOMScoreAdjust", "-500"}, {"ctrlz-agent", "Service.OOMScoreAdjust", "-500"},
	} {
		if got := val(c[0], c[1]); got != c[2] {
			bad("%s: %s is %q, want %q", c[0], c[1], got, c[2])
		}
	}
	for _, n := range []string{"ctrlz-block", "ctrlz-xrayctl", "ctrlz-xray@"} {
		noCap(n)
	}
	if v := val("ctrlz-block", "Service.User"); v != "ctrlz-block" {
		bad("ctrlz-block runs as %q", v)
	}
	if !sameSet(units["ctrlz-block"].Words("Service.RestrictAddressFamilies"), []string{"AF_UNIX"}) {
		bad("ctrlz-block: RestrictAddressFamilies must be AF_UNIX alone")
	}
	if !sameSet(units["ctrlz-block"].Words("Service.ReadWritePaths"), []string{"/run/ctrlz-block"}) {
		bad("ctrlz-block: ReadWritePaths must be /run/ctrlz-block alone")
	}
	// The proxy parses every hostile hello and block holds signing keys; neither may
	// read a file of ours (5.1), so the configuration and the store are out of sight.
	for _, n := range []string{"ctrlz-proxy", "ctrlz-block"} {
		inacc := " " + strings.Join(units[n].Words("Service.InaccessiblePaths"), " ") + " "
		if !strings.Contains(inacc, " /var/lib/ctrlz ") || !strings.Contains(inacc, " -/run/ctrlz ") {
			bad("%s: /var/lib/ctrlz and /run/ctrlz must be inaccessible", n)
		}
		// Neither uses a temporary file, and the private ones are on the state disk.
		if !strings.Contains(inacc, " /tmp ") || !strings.Contains(inacc, " /var/tmp ") {
			bad("%s: /tmp and /var/tmp must be inaccessible", n)
		}
		// What is written to either stays in memory after the process and is counted
		// against no ceiling.
		if !strings.Contains(inacc, " /dev/shm ") || val(n, "Service.PrivateIPC") != "yes" {
			bad("%s: /dev/shm must be inaccessible and PrivateIPC yes", n)
		}
		if got := units[n].Words("Service.TemporaryFileSystem"); len(got) != 1 || got[0] != "/etc/ctrlz:ro" {
			bad("%s: /etc/ctrlz must be an empty tmpfs", n)
		}
	}
	for _, n := range []string{"ctrlz-xrayctl", "ctrlz-xray@"} {
		// The Xray binary never runs under another uid than ctrlz-xray (7.5), and
		// the slot files and the store are out of sight (7.6).
		if v := val(n, "Service.User"); v != "ctrlz-xray" {
			bad("%s runs as %q, want ctrlz-xray", n, v)
		}
		if !strings.Contains(" "+strings.Join(units[n].Words("Service.InaccessiblePaths"), " ")+" ", " /var/lib/ctrlz ") {
			bad("%s: /var/lib/ctrlz must be inaccessible", n)
		}
		if got := units[n].Words("Service.TemporaryFileSystem"); len(got) != 1 || got[0] != "/etc/ctrlz:ro" {
			bad("%s: /etc/ctrlz must be an empty tmpfs", n)
		}
	}
	if len(units["ctrlz-xray@"]["Install.WantedBy"]) != 0 {
		bad("ctrlz-xray@ must not be enabled; the agent starts the active slot")
	}
	if !strings.HasSuffix(val("ctrlz-xray@", "Service.ExecStart"), "ctrlz-node xray-run %i") {
		bad("ctrlz-xray@: ExecStart must run xray-run for its instance")
	}
	// The control service runs on while the allow file is replaced by a rename, so it binds the
	// directory of that file, which the install makes, and with no dash.
	if got := units["ctrlz-xrayctl"].Words("Service.BindReadOnlyPaths"); !sameSet(got, []string{"/etc/ctrlz/versions"}) {
		bad("ctrlz-xrayctl: BindReadOnlyPaths is %v, want the directory /etc/ctrlz/versions", got)
	}
	// Of its config a slot sees its own two files and the allow file.
	for _, w := range units["ctrlz-xray@"].Words("Service.BindReadOnlyPaths") {
		if !strings.HasPrefix(w, "/etc/ctrlz/xray/%i.") && strings.TrimPrefix(w, "-") != "/etc/ctrlz/versions/xray.allow" {
			bad("ctrlz-xray@: %s is visible to a slot", w)
		}
	}
}

// boundFiles are the binds that are not of a directory of the install, "<unit> <word>", each
// with why it is right. A bind holds the file that had the name when the unit started: a
// rename over it, which is how the node writes such files, is never seen by the running unit,
// and with a dash a file that is not there yet is skipped without a word.
var boundFiles = map[string]string{
	"ctrlz-xray@ /etc/ctrlz/xray/%i.json":         "Xray reads it once, at its start, and every start binds it afresh",
	"ctrlz-xray@ /etc/ctrlz/xray/%i.version":      "xray-run reads it once, at its start, and every start binds it afresh",
	"ctrlz-xray@ -/etc/ctrlz/versions/xray.allow": "xray-run reads it once and ends without it; Restart= then binds again",
}

// checkBinds refuses a bind of anything but a directory of dirs.conf, without a dash, unless
// boundFiles gives its reason.
func checkBinds(units map[string]Unit, dirs []Dir, bad func(string, ...any)) {
	for name, u := range units {
		for _, key := range []string{"Service.BindPaths", "Service.BindReadOnlyPaths"} {
			for _, w := range u.Words(key) {
				src, _, _ := strings.Cut(w, ":")
				if dirOf(dirs, src).Path != "" || boundFiles[name+" "+w] != "" {
					continue
				}
				bad("%s: %s binds %s: a bind of a file never sees a rename over it, so only a directory of dirs.conf with no dash, or an entry of boundFiles, may be bound", name, strings.TrimPrefix(key, "Service."), w)
			}
		}
	}
}

// checkTmpfiles holds the run directories of 3.3: the set, and for each its owner,
// its group and its mode.
func checkTmpfiles(text string, acc Accounts, bad func(string, ...any)) {
	have := map[string][3]string{}
	for _, f := range lines(text) {
		if len(f) != 6 || f[0] != "d" {
			bad("tmpfiles: bad line %q", strings.Join(f, " "))
			continue
		}
		have[f[1]] = [3]string{f[3], f[4], f[2]}
		if _, ok := acc.Users[f[3]]; !ok {
			bad("tmpfiles: %s is owned by %s, which is not a declared user", f[1], f[3])
		}
		known := false
		for _, g := range acc.Groups {
			known = known || g == f[4]
		}
		if !known {
			bad("tmpfiles: %s has group %s, which is not declared", f[1], f[4])
		}
	}
	for p, want := range runDirs {
		if got, ok := have[p]; !ok || got != want {
			bad("tmpfiles: %s is %v, want %v", p, have[p], want)
		}
	}
	for p := range have {
		if _, ok := runDirs[p]; !ok {
			bad("tmpfiles: %s is not a run directory of 3.3", p)
		}
	}
}

// loggingPinned is every setting of SC 5.2a that keeps a query name out of a log.
var loggingPinned = [][2]string{
	{"verbosity", "0"}, {"use-syslog", "no"}, {"logfile", `"/dev/null"`},
	{"log-queries", "no"}, {"log-replies", "no"}, {"log-servfail", "no"},
	{"log-local-actions", "no"}, {"log-tag-queryreply", "no"}, {"val-log-level", "0"},
}

// loggingProblems lists what is wrong with the logging settings of one rendered
// configuration. Unbound takes the last value of a repeated key, so a key must stand
// once or a later line could undo the pinned one. A dnstap clause streams every query
// name and client address to a socket, and an include: can bring in any setting this
// check never sees, so neither may appear in the rendered file at all.
func loggingProblems(conf string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(conf))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "dnstap") || strings.HasPrefix(line, "include") {
			key, _, _ := strings.Cut(line, ":")
			out = append(out, fmt.Sprintf("%s must not appear in the rendered configuration (it can send queries to a socket or hide a setting from this check, SC 5.2a)", key))
		}
	}
	for _, kv := range loggingPinned {
		vals := keyValues(conf, kv[0])
		if len(vals) != 1 || vals[0] != kv[1] {
			out = append(out, fmt.Sprintf("%s must be set once, to %s, in the rendered configuration (it keeps queries out of the journal, SC 5.2a); found %q", kv[0], kv[1], vals))
		}
	}
	return out
}

// unboundLogging pins, on what the agent renders for both Unbound processes, the two
// halves of the logging rule of SC 5.2a: the unit sends standard error to the journal,
// so what Unbound writes must be its errors only and never a query. Every setting that
// can put a query name into a log is pinned, not the three that are the usual ones:
// log-servfail, log-local-actions and a validator log level above 0 name the queries
// they concern at verbosity 0, and logfile or use-syslog decide where the lines go.
func unboundLogging(bad func(string, ...any)) {
	for _, k := range []unbound.Kind{unbound.Identified, unbound.Free} {
		conf, err := unbound.Render(unbound.DefaultParams(k))
		if err != nil {
			bad("unbound %s: the template does not render: %v", k.String(), err)
			continue
		}
		for _, p := range loggingProblems(conf) {
			bad("unbound %s: %s", k.String(), p)
		}
	}
}

// keyValues is the value of every line of conf that sets key, in file order.
func keyValues(conf, key string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(conf))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if v, ok := strings.CutPrefix(line, key+":"); ok {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return out
}

func dirOf(dirs []Dir, path string) Dir {
	for _, d := range dirs {
		if d.Path == path {
			return d
		}
	}
	return Dir{}
}
