package pkgcheck

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
)

const realPackaging = "../../packaging"

var (
	treeOnce  sync.Once
	treeFiles map[string][]byte
	treeErr   error
)

// packagingFiles reads packaging/ once; every mutant case then copies from memory,
// which matters where the repository is on a slow mount.
func packagingFiles() (map[string][]byte, error) {
	treeOnce.Do(func() {
		treeFiles = map[string][]byte{}
		treeErr = filepath.WalkDir(realPackaging, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, _ := filepath.Rel(realPackaging, p)
			b, err := os.ReadFile(p)
			treeFiles[rel] = b
			return err
		})
	})
	return treeFiles, treeErr
}

func copyTree(t *testing.T) string {
	t.Helper()
	files, err := packagingFiles()
	if err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	for rel, b := range files {
		p := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func mutate(t *testing.T, root, rel, from, to string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), from) {
		t.Fatalf("%s does not contain %q: the mutant would test nothing", rel, from)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), from, to, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
}

func hasFinding(fs []Finding, sub string) bool {
	for _, f := range fs {
		if strings.Contains(string(f), sub) {
			return true
		}
	}
	return false
}

// The real files are clean. This is N11's install-layout half: group ctrlz holds
// only ctrlz-dns and ctrlz-agent; the agent's polkit actions and writable paths
// are exactly those of 7.1.
func TestRealPackagingIsClean(t *testing.T) {
	if fs := Check(realPackaging); len(fs) != 0 {
		t.Fatalf("findings:\n%s", strings.Join(toStrings(fs), "\n"))
	}
}

func toStrings(fs []Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = string(f)
	}
	return out
}

func TestParsedValuesAreTheSpec(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(realPackaging, "polkit/50-ctrlz-agent.rules"))
	if err != nil {
		t.Fatal(err)
	}
	p := ParsePolkit(string(b))
	if p.User != "ctrlz-agent" || !sameSet(p.Units, AgentUnits) || !sameSet(p.Verbs, AgentVerbs) || p.Yes != 1 || !p.DefaultNo {
		t.Fatalf("polkit parsed as %+v", p)
	}
	ab, _ := os.ReadFile(filepath.Join(realPackaging, "accounts.conf"))
	a, err := ParseAccounts(string(ab))
	if err != nil {
		t.Fatal(err)
	}
	if !sameSet(a.Members["ctrlz"], []string{"ctrlz-dns", "ctrlz-agent"}) {
		t.Fatalf("group ctrlz members %v", a.Members["ctrlz"])
	}
	ub, _ := os.ReadFile(filepath.Join(realPackaging, "systemd/ctrlz-agent.service"))
	u := ParseUnit(string(ub))
	if !sameSet(u.Words("Service.ReadWritePaths"), []string{"/var/lib/ctrlz", "/etc/ctrlz/unbound", "/etc/ctrlz/chrony", "/etc/ctrlz/xray"}) {
		t.Fatalf("agent ReadWritePaths %v", u.Words("Service.ReadWritePaths"))
	}
}

// Each case is a change to the packaging that widens a right or loses a rule; the
// check must name it. The first two are the mutants N11 lists.
func TestMutantsAreFound(t *testing.T) {
	cases := []struct {
		name, file, from, to, want string
	}{
		{"manage-units for every unit", "polkit/50-ctrlz-agent.rules", `units.indexOf(action.lookup("unit")) >= 0 &&`, ``, "not conditioned"},
		{"manage-units for every unit (grant by user only)", "polkit/50-ctrlz-agent.rules", `if (action.id === "org.freedesktop.systemd1.manage-units" &&`, `if (action.id === "org.freedesktop.systemd1.manage-units" ||`, "not conditioned"},
		{"agent may run apt: a writable path", "systemd/ctrlz-agent.service", `ReadWritePaths=/var/lib/ctrlz `, `ReadWritePaths=/var/lib/dpkg /var/lib/ctrlz `, "ReadWritePaths"},
		{"agent may run apt: a capability", "systemd/ctrlz-agent.service", `CapabilityBoundingSet=CAP_NET_ADMIN`, `CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_OVERRIDE`, "CAP_NET_ADMIN only"},
		{"agent may run apt: a privileged pre-start", "systemd/ctrlz-agent.service", "[Service]\n", "[Service]\nExecStartPre=+/usr/bin/apt-get update\n", "ExecStartPre"},
		{"agent may run apt: no NoNewPrivileges", "systemd/ctrlz-agent.service", `NoNewPrivileges=yes`, `NoNewPrivileges=no`, "NoNewPrivileges"},
		{"agent may run apt: a polkit action", "polkit/50-ctrlz-agent.rules", `action.id === "org.freedesktop.systemd1.manage-units" &&`, `(action.id === "org.freedesktop.systemd1.manage-units" || action.id === "org.freedesktop.systemd1.manage-unit-files") &&`, "actions are"},
		{"polkit: another unit", "polkit/50-ctrlz-agent.rules", `"chrony.service"`, `"chrony.service", "apt-daily.service"`, "units are"},
		{"polkit: reload verb", "polkit/50-ctrlz-agent.rules", `["start", "stop", "restart"]`, `["start", "stop", "restart", "reload"]`, "verbs are"},
		{"polkit: another user", "polkit/50-ctrlz-agent.rules", `subject.user !== "ctrlz-agent"`, `subject.user !== "ctrlz-dns"`, "the rule is for user"},
		{"polkit: no default refusal", "polkit/50-ctrlz-agent.rules", "    return polkit.Result.NO;\n", "    return polkit.Result.NOT_HANDLED;\n", "refuse everything else"},
		{"polkit: a second grant", "polkit/50-ctrlz-agent.rules", "    return polkit.Result.NO;\n", "    return polkit.Result.YES;\n", "grants in 2 places"},
		{"proxy in group ctrlz", "accounts.conf", "member ctrlz-dns ctrlz\n", "member ctrlz-dns ctrlz\nmember ctrlz-proxy ctrlz\n", "group ctrlz has members"},
		{"unbound in group ctrlz", "accounts.conf", "member ctrlz-dns ctrlz\n", "member ctrlz-dns ctrlz\nmember ctrlz-unbound ctrlz\n", "must not be in group ctrlz"},
		{"agent leaves group ctrlz", "accounts.conf", "member ctrlz-agent ctrlz\n", "", "group ctrlz has members"},
		{"unbound primary is ctrlz", "accounts.conf", "user ctrlz-unbound ctrlz-unbound /var/lib/ctrlz-unbound", "user ctrlz-unbound ctrlz /var/lib/ctrlz-unbound", "primary group"},
		{"blobs without setgid", "dirs.conf", "/var/lib/ctrlz/blobs ctrlz-agent ctrlz 2750", "/var/lib/ctrlz/blobs ctrlz-agent ctrlz 0750", "setgid"},
		{"keys open to the group", "dirs.conf", "/var/lib/ctrlz/keys ctrlz-agent ctrlz 0700", "/var/lib/ctrlz/keys ctrlz-agent ctrlz 0750", "0700"},
		{"bundles listable by the group", "dirs.conf", "/var/lib/ctrlz/bundles ctrlz-agent ctrlz 2710", "/var/lib/ctrlz/bundles ctrlz-agent ctrlz 2750", "mode 2710"},
		{"geoip not readable by dns", "dirs.conf", "/var/lib/ctrlz/bundles/geoip ctrlz-agent ctrlz 2750", "/var/lib/ctrlz/bundles/geoip ctrlz-agent ctrlz 0700", "mode 2750"},
		{"a unit forgotten by files.conf", "files.conf", "systemd/ctrlz-proxy.service /etc/systemd/system/ctrlz-proxy.service 0644\n", "", "in no list"},
		{"no core limit", "systemd/ctrlz-dns.service", "LimitCORE=0\n", "", "LimitCORE"},
		{"dns with a second capability", "systemd/ctrlz-dns.service", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE only"},
		{"unbound restarts itself", "systemd/ctrlz-unbound.service", "Restart=no", "Restart=always", "Restart must be no"},
		{"unbound without AF_NETLINK", "systemd/ctrlz-unbound.service", "AF_UNIX AF_NETLINK", "AF_UNIX", "AF_NETLINK"},
		{"unbound stderr to null again", "systemd/ctrlz-unbound.service", "StandardError=journal", "StandardError=null", "StandardError must be journal"},
		{"free unbound stdout to the journal", "systemd/ctrlz-unbound-free.service", "StandardOutput=null", "StandardOutput=journal", "StandardOutput must be null"},
		{"free unbound without AF_NETLINK", "systemd/ctrlz-unbound-free.service", "AF_UNIX AF_NETLINK", "AF_UNIX", "AF_NETLINK"},
		{"node.sh fetch without the connection retry", "install/node.sh", "7 | 18 | 35 | 52 | 55 | 56) ;;", "7) ;;", "connection"},
		{"unbound enabled", "systemd/ctrlz-unbound-free.service", "UMask=0027\n", "UMask=0027\n[Install]\nWantedBy=multi-user.target\n", "must not be enabled"},
		{"free unbound without a memory ceiling", "systemd/ctrlz-unbound-free.service", "MemoryMax=512M\n", "", "MemoryMax"},
		{"free unbound with a per-cpu quota", "systemd/ctrlz-unbound-free.service", "MemoryMax=512M\n", "MemoryMax=512M\nCPUQuota=25%\n", "CPUQuota"},
		{"agent writes to the whole of /etc", "systemd/ctrlz-agent.service", "/etc/ctrlz/unbound /etc/ctrlz/chrony", "/etc", "ReadWritePaths"},
		{"agent with RestrictSUIDSGID", "systemd/ctrlz-agent.service", "RestrictRealtime=yes\n", "RestrictRealtime=yes\nRestrictSUIDSGID=yes\n", "RestrictSUIDSGID"},
		{"agent cannot see other users' processes", "systemd/ctrlz-agent.service", "RestrictRealtime=yes\n", "RestrictRealtime=yes\nProtectProc=invisible\n", "ProtectProc"},
		{"agent sees only process directories of /proc", "systemd/ctrlz-agent.service", "RestrictRealtime=yes\n", "RestrictRealtime=yes\nProcSubset=pid\n", "ProcSubset"},
		{"chronyd may read all of /etc", "apparmor/local-usr.sbin.chronyd", "/etc/ctrlz/chrony/** r,", "/etc/** r,", "apparmor chronyd"},
		{"chronyd may write the drop-in", "apparmor/local-usr.sbin.chronyd", "/etc/ctrlz/chrony/** r,", "/etc/ctrlz/chrony/** rw,", "must be read-only"},
		{"chronyd profile forgotten by files.conf", "files.conf", "apparmor/local-usr.sbin.chronyd /etc/apparmor.d/local/usr.sbin.chronyd 0644\n", "", "in no list"},
		{"core dumps kept", "coredump/ctrlz.conf", "Storage=none", "Storage=external", "Storage must be none"},
		{"ephemeral range reaches the free ports", "sysctl/60-ctrlz.conf", "10240 39999", "10240 60999", "ip_local_port_range"},
		{"the old port range", "sysctl/60-ctrlz.conf", "10240 39999", "32768 39999", "ip_local_port_range"},
		{"conntrack at the P4 value", "sysctl/60-ctrlz.conf", "nf_conntrack_max = 524288", "nf_conntrack_max = 262144", "nf_conntrack_max must be 524288"},
		{"a conntrack timeout dropped", "sysctl/60-ctrlz.conf", "-net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30\n", "", "nf_conntrack_tcp_timeout_time_wait"},
		{"the input queue left at the kernel's default", "sysctl/60-ctrlz.conf", "net.core.netdev_max_backlog = 16384", "net.core.netdev_max_backlog = 1000", "netdev_max_backlog"},
		{"tcp_mem raised", "sysctl/60-ctrlz.conf", "net.ipv4.tcp_mem = 786432 1048576 1572864", "net.ipv4.tcp_mem = 786432 1048576 9999999", "tcp_mem"},
		{"proxy with a second capability", "systemd/ctrlz-proxy.service", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW", "CAP_NET_BIND_SERVICE only"},
		{"proxy with no descriptor limit", "systemd/ctrlz-proxy.service", "LimitNOFILE=524288", "LimitNOFILE=1024", "LimitNOFILE"},
		{"proxy with no memory ceiling", "systemd/ctrlz-proxy.service", "MemoryMax=2G", "MemoryMax=infinity", "MemoryMax"},
		{"block with the network", "systemd/ctrlz-block.service", "RestrictAddressFamilies=AF_UNIX", "RestrictAddressFamilies=AF_UNIX AF_INET", "AF_UNIX alone"},
		{"block with a capability", "systemd/ctrlz-block.service", "CapabilityBoundingSet=\n", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n", "no capability"},
		{"block writes elsewhere", "systemd/ctrlz-block.service", "ReadWritePaths=/run/ctrlz-block", "ReadWritePaths=/run/ctrlz-block /var/lib/ctrlz", "ReadWritePaths must be"},
		{"block in the proxy's group", "accounts.conf", "member ctrlz-proxy ctrlz-link\n", "member ctrlz-proxy ctrlz-link\nmember ctrlz-block ctrlz-link\n", "group ctrlz-link has members"},
		{"xray slot in the xrayctl group", "accounts.conf", "member ctrlz-agent ctrlz-xrayctl\n", "member ctrlz-agent ctrlz-xrayctl\nmember ctrlz-xray ctrlz-xrayctl\n", "group ctrlz-xrayctl has members"},
		{"xrayctl directory not setgid", "tmpfiles/ctrlz.conf", "2750 ctrlz-xray ", "0750 ctrlz-xray ", "ctrlz-xrayctl"},
		{"block sees the node's configuration", "systemd/ctrlz-block.service", "TemporaryFileSystem=/etc/ctrlz:ro\n", "", "empty tmpfs"},
		{"proxy sees the store", "systemd/ctrlz-proxy.service", "InaccessiblePaths=/var/lib/ctrlz -/run/ctrlz", "InaccessiblePaths=/var/lib/nothing", "must be inaccessible"},
		{"block directory not setgid to the proxy's group", "tmpfiles/ctrlz.conf", "2711 ctrlz-block  ctrlz-link ", "0711 ctrlz-block  ctrlz-block", "ctrlz-block"},
		{"xray slot enabled", "systemd/ctrlz-xray@.service", "UMask=0077\n", "UMask=0077\n[Install]\nWantedBy=multi-user.target\n", "must not be enabled"},
		{"xray slot sees the store", "systemd/ctrlz-xray@.service", "InaccessiblePaths=/var/lib/ctrlz", "InaccessiblePaths=/var/lib/nothing", "must be inaccessible"},
		{"xray slot sees the whole of /etc/ctrlz", "systemd/ctrlz-xray@.service", "TemporaryFileSystem=/etc/ctrlz:ro\n", "", "empty tmpfs"},
		{"xray slot sees another file", "systemd/ctrlz-xray@.service", "/etc/ctrlz/versions/xray.allow", "/etc/ctrlz/unbound/identified.conf", "visible to a slot"},
		{"xray slot as another user", "systemd/ctrlz-xray@.service", "User=ctrlz-xray", "User=ctrlz-agent", "runs as"},
		{"xray slot with a capability", "systemd/ctrlz-xray@.service", "CapabilityBoundingSet=\n", "CapabilityBoundingSet=CAP_NET_ADMIN\n", "no capability"},
		{"xray slot with the default stop time", "systemd/ctrlz-xray@.service", "TimeoutStopSec=10\n", "", "TimeoutStopSec"},
		{"xrayctl without its task limit", "systemd/ctrlz-xrayctl.service", "TasksMax=64\n", "", "TasksMax"},
		{"xrayctl binds the allow file itself", "systemd/ctrlz-xrayctl.service", "BindReadOnlyPaths=/etc/ctrlz/versions\n", "BindReadOnlyPaths=-/etc/ctrlz/versions/xray.allow\n", "a bind of a file"},
		{"xrayctl hides a missing directory", "systemd/ctrlz-xrayctl.service", "BindReadOnlyPaths=/etc/ctrlz/versions\n", "BindReadOnlyPaths=-/etc/ctrlz/versions\n", "a bind of a file"},
		{"xrayctl sees no list", "systemd/ctrlz-xrayctl.service", "BindReadOnlyPaths=/etc/ctrlz/versions\n", "", "want the directory"},
		{"a unit binds one file", "systemd/ctrlz-proxy.service", "TemporaryFileSystem=/etc/ctrlz:ro\n", "TemporaryFileSystem=/etc/ctrlz:ro\nBindReadOnlyPaths=/etc/ctrlz/agent.conf\n", "a bind of a file"},
		{"a unit binds one file read-write", "systemd/ctrlz-block.service", "TemporaryFileSystem=/etc/ctrlz:ro\n", "TemporaryFileSystem=/etc/ctrlz:ro\nBindPaths=/etc/ctrlz/agent.conf:/run/a\n", "a bind of a file"},
		{"dns writes outside its socket directory", "systemd/ctrlz-dns.service", "ReadWritePaths=/run/ctrlz-link", "ReadWritePaths=/run/ctrlz-link /var/lib/ctrlz", "writes nowhere"},
		{"dns owns its spool directory", "dirs.conf", "/var/lib/ctrlz/spool/log ctrlz-agent ctrlz 2770", "/var/lib/ctrlz/spool/log ctrlz-dns ctrlz 2770", "must be ctrlz-agent ctrlz 2770"},
		{"spool directory open to others", "dirs.conf", "/var/lib/ctrlz/spool/cnt ctrlz-agent ctrlz 2770", "/var/lib/ctrlz/spool/cnt ctrlz-agent ctrlz 2777", "open to others"},
		{"dns can reach the bad directory", "dirs.conf", "/var/lib/ctrlz/spool/bad ctrlz-agent ctrlz 0700", "/var/lib/ctrlz/spool/bad ctrlz-agent ctrlz 2770", "spool/bad must be"},
		{"dns writes the whole spool", "systemd/ctrlz-dns.service", "/var/lib/ctrlz/spool/log /var/lib/ctrlz/spool/cnt", "/var/lib/ctrlz/spool", "writes nowhere"},
		{"dns without its OOM score", "systemd/ctrlz-dns.service", "OOMScoreAdjust=-500\n", "", "OOMScoreAdjust"},
		{"polkit: the block unit", "polkit/50-ctrlz-agent.rules", `"chrony.service"`, `"chrony.service", "ctrlz-block.service"`, "units are"},
		{"run directory open to others", "tmpfiles/ctrlz.conf", "d /run/ctrlz-link          0750", "d /run/ctrlz-link          0755", "ctrlz-link"},
		{"run directory of a group that is not declared", "tmpfiles/ctrlz.conf", "ctrlz-xrayctl  -", "ctrlz-nobody    -", "not declared"},
		{"a run directory forgotten", "tmpfiles/ctrlz.conf", "d /run/ctrlz-xray-b        0700 ctrlz-xray   ctrlz-xray     -\n", "", "ctrlz-xray-b"},
		{"tmpfiles forgotten by files.conf", "files.conf", "tmpfiles/ctrlz.conf /etc/tmpfiles.d/ctrlz.conf 0644\n", "", "in no list"},
		{"syn cookies off", "sysctl/60-ctrlz.conf", "net.ipv4.tcp_syncookies = 1", "net.ipv4.tcp_syncookies = 0", "tcp_syncookies"},
		{"apport's core pattern left in place", "sysctl/60-ctrlz.conf", "kernel.core_pattern = |/usr/lib/systemd/systemd-coredump", "kernel.core_pattern = |/usr/share/apport/apport", "core_pattern"},
		{"no core pattern", "sysctl/60-ctrlz.conf", "kernel.core_pattern", "#kernel.core_pattern", "core_pattern"},
		{"small socket buffer", "sysctl/60-ctrlz.conf", "net.core.rmem_max = 7500000", "net.core.rmem_max = 212992", "quic-go wants"},
		{"chrony names a pool", "chrony/chrony.conf", "rtcsync\n", "rtcsync\npool ntp.ubuntu.com\n", "only source"},
		{"chrony without sourcedir", "chrony/chrony.conf", "sourcedir /etc/ctrlz/chrony", "", "sourcedir"},
		{"chrony reads the agent directory as a confdir", "chrony/chrony.conf", "sourcedir /etc/ctrlz/chrony", "confdir /etc/ctrlz/chrony", "confdir"},
		{"chrony leaves nosystemcert to the agent", "chrony/chrony.conf", "nosystemcert\n", "", "fix user"},
		{"chrony without its fixed user", "chrony/chrony.conf", "user _chrony\n", "", "fix user"},
		{"node.sh without --fleet-dns-ips", "install/node.sh", "--fleet-dns-ips) FLEET=$2 ;;", "", "--fleet-dns-ips"},
		{"node.sh without the resolver refusal", "install/node.sh", "\ncheck_resolver /run/systemd/resolve/resolv.conf /etc/resolv.conf\n", "\n", "resolver"},
		{"node.sh refuses only one resolver file", "install/node.sh", "check_resolver /run/systemd/resolve/resolv.conf /etc/resolv.conf", "check_resolver /etc/resolv.conf", "both resolver files"},
		{"node.sh without the downloads step", "install/node.sh", "\nstop_host_downloads /lib/systemd/system /usr/lib/systemd/system /etc/systemd/system\n", "\n", "own downloads"},
		{"node.sh forgets a download unit", "install/node.sh", "esm-cache.service", "esm-cache.timer", "esm-cache.service"},
		{"token in an argument", "install/node.sh", "--token-stdin is required", "--token X is required", "stdin only"},
		{"token to curl in an argument", "install/node.sh", `-H "@$TOK/token.hdr"`, `-H "Authorization: Bearer x"`, "-H @file"},
		{"apt with its sources", "install/apply.sh", "-o Dir::Etc::sourcelist=/dev/null ", "", "network sources off"},
		{"no restore on failure", "install/apply.sh", "trap cleanup EXIT", "trap : EXIT", "failure restore"},
		{"no dpkg lock wait in the real run", "install/apply.sh", " -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 \\\n\t\t\tinstall", " -o Dpkg::Options::=--force-confold \\\n\t\t\tinstall", "wait for the dpkg lock"},
		{"no dpkg lock wait in the dry run", "install/apply.sh", " -o DPkg::Lock::Timeout=300 install", " install", "wait for the dpkg lock"},
		{"the real run with files alone", "install/apply.sh", "install $NAMED \"$@\" >/dev/null", "install \"$@\" >/dev/null", "name the same package"},
		{"apt with --no-download", "install/apply.sh", "apt-get -y --no-install-recommends \\", "apt-get -y --no-download --no-install-recommends \\", "--no-download"},
		{"no second question without the host's packages", "install/apply.sh", "! of_the_node \"$f\"", "false", "asked again"},
		{"timesyncd purged by hand", "install/apply.sh", "set -- \"$@\" systemd-timesyncd-", "dpkg --purge systemd-timesyncd", "systemd-timesyncd"},
		{"services may start during apt", "install/apply.sh", "\thold_services\n", "", "hold_services"},
		{"distribution chrony config during apt", "install/apply.sh", "\tput_chrony_conf\n", "", "put_chrony_conf"},
		{"debs: apt with its sources", "install/apply-debs.sh", "-o Dir::Etc::sourcelist=/dev/null ", "", "network sources off"},
		{"debs: no dpkg lock wait in the dry run", "install/apply-debs.sh", "-o DPkg::Lock::Timeout=300 install", "install", "wait for the dpkg lock"},
		{"debs: no dry run refusal of a removal", "install/apply-debs.sh", "would remove other packages", "would do something", "dry run"},
		{"debs: no restore on failure", "install/apply-debs.sh", "trap cleanup EXIT", "trap : EXIT", "trap cleanup EXIT"},
		{"debs: no floor", "install/apply-debs.sh", "UNBOUND_FLOOR='1.19.2-1ubuntu3.1'", "UNBOUND_FLOOR='1.0'", "UNBOUND_FLOOR"},
		{"debs: another root tag", "install/apply-debs.sh", "ROOT_TAG=38696", "ROOT_TAG=20326", "ROOT_TAG=38696"},
		{"debs: needrestart restarts services", "install/apply-debs.sh", "NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1", "NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1", "NEEDRESTART_MODE=l"},
		{"debs: the printed command restarts services", "install/apply-debs.sh", "NEEDRESTART_MODE=l apt-get -y --no-remove", "NEEDRESTART_MODE=a apt-get -y --no-remove", "wherever it is set"},
		{"debs: no dpkg lock wait in the real run", "install/apply-debs.sh", "-o DPkg::Lock::Timeout=300 \\\n\t\tinstall", "\\\n\t\tinstall", "wait for the dpkg lock"},
		{"debs: no dry run", "install/apply-debs.sh", "sim=$(dry_run \"$@\") || {", "sim=$(true) || {", "dry run"},
		{"debs: the real run with files alone", "install/apply-debs.sh", "\t\tinstall $NAMED \"$@\"", "\t\tinstall \"$@\"", "name the same package"},
		{"debs: the dry run without the pins", "install/apply-debs.sh", "$APT_OPTS $PIN_OPTS -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 install", "$APT_OPTS -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 install", "the same pins"},
		{"debs: the real run may remove", "install/apply-debs.sh", "apt-get -y --no-remove --no-install-recommends $ALLOW", "apt-get -y --no-install-recommends $ALLOW", "--no-remove"},
		{"debs: unbound takes --repair", "install/apply-debs.sh", "[ \"$4\" = --repair ] && [ \"$MODE\" = os ]", "[ \"$4\" = --repair ]", "--repair"},
		{"debs: any release of Ubuntu", "install/apply-debs.sh", "[ \"$(os_field VERSION_ID)\" = 24.04 ]", "true", "VERSION_ID"},
		{"debs: any architecture", "install/apply-debs.sh", "[ \"$arch\" = \"$HOSTARCH\" ]", "true", "HOSTARCH"},
		{"debs: an unfinished host repaired unasked", "install/apply-debs.sh", "if [ -z \"$REPAIR\" ]; then", "if false; then", "REPAIR"},
		{"debs: a dropped session cuts the repair", "install/apply-debs.sh", "$APT_SESSION dpkg --force-confold", "dpkg --force-confold", "--configure -a"},
		{"debs: a printed unpack", "install/apply-debs.sh", "fix \"dpkg --remove$removing\"", "fix \"dpkg --unpack$removing\"", "--unpack"},
		{"debs: services start while the Unbound packages install", "install/apply-debs.sh", "[ \"$MODE\" = os ] || hold_services\n", "", "hold_services"},
		{"debs: a host with broken dependencies reads as done", "install/apply-debs.sh", "apt-get check $APT_OPTS", "true $APT_OPTS", "apt-get check"},
		{"debs: a purge by hand", "install/apply-debs.sh", "release_services\n\n# What is installed now", "dpkg --purge x\n\n# What is installed now", "dpkg --purge"},
		{"debs: apt update", "install/apply-debs.sh", "# shellcheck disable=SC2046\nset -- ", "apt-get update\n# shellcheck disable=SC2046\nset -- ", "network or the package index"},
		{"apt update in the install", "install/apply.sh", "\tset -- \"$STAGE\"/debs/*.deb\n", "\tapt-get update\n\tset -- \"$STAGE\"/debs/*.deb\n", "network or the package index"},
	}
	for _, c := range cases {
		root := copyTree(t)
		mutate(t, root, c.file, c.from, c.to)
		fs := Check(root)
		if !hasFinding(fs, c.want) {
			t.Errorf("%s: no finding mentioning %q; got %v", c.name, c.want, toStrings(fs))
		}
	}
}

func TestParsersRefuseBadLines(t *testing.T) {
	if _, err := ParseAccounts("user a b\n"); err == nil {
		t.Error("short user line accepted")
	}
	if _, err := ParseAccounts("wat x\n"); err == nil {
		t.Error("unknown line accepted")
	}
	if _, err := ParseDirs("/a b c\n"); err == nil {
		t.Error("short dirs line accepted")
	}
	if _, err := ParseFiles("a b\n"); err == nil {
		t.Error("short files line accepted")
	}
	u := ParseUnit("[Service]\nCapabilityBoundingSet=CAP_A\nCapabilityBoundingSet=\n")
	if len(u.Words("Service.CapabilityBoundingSet")) != 0 {
		t.Error("an empty assignment must reset, as systemd does")
	}
	if _, ok := ParseUnit("[Service]\nUser=a\nUser=b\n").One("Service.User"); ok {
		t.Error("a key set twice must be reported")
	}
}

func TestApparmorAdditionsAreNarrow(t *testing.T) {
	for _, c := range []struct{ name, from, to, want string }{
		{"the whole of /etc", "/etc/ctrlz/unbound/free.conf r,\n", "/etc/ctrlz/unbound/free.conf r,\n/etc/** r,\n", "paths are"},
		{"execute", "/usr/share/dns/root.key r,", "/usr/share/dns/root.key rix,", "permissions"},
		{"write the config", "/etc/ctrlz/unbound/identified.conf r,", "/etc/ctrlz/unbound/identified.conf rw,", "read-only"},
		{"a missing directory", "/run/ctrlz-unbound-free/ rw,\n", "", "paths are"},
		{"not a rule", "/usr/share/dns/root.hints r,", "/usr/share/dns/root.hints", "is not"},
		{"the root zone is writable", "/etc/ctrlz/unbound/root.zone r,", "/etc/ctrlz/unbound/root.zone rw,", "read-only"},
		{"the root zone is not listed", "/etc/ctrlz/unbound/root.zone r,\n", "", "paths are"},
	} {
		root := copyTree(t)
		mutate(t, root, "apparmor/local-usr.sbin.unbound", c.from, c.to)
		if fs := Check(root); !hasFinding(fs, c.want) {
			t.Errorf("%s: no finding mentioning %q; got %v", c.name, c.want, toStrings(fs))
		}
	}
}

// The logging pin of SC 5.2a covers every setting that can write a query name, and a
// repeated key fails it: Unbound uses the last value, so a later "verbosity: 2" would
// undo the pinned one while a check that only looks for the good line stays green
// (CA-r1-5).
func TestUnboundLoggingPinCatchesEveryQuerySetting(t *testing.T) {
	conf, err := unbound.Render(unbound.DefaultParams(unbound.Identified))
	if err != nil {
		t.Fatal(err)
	}
	if p := loggingProblems(conf); len(p) != 0 {
		t.Fatalf("the real template fails its own pin: %v", p)
	}
	for _, c := range []struct{ name, from, to string }{
		{"servfail logged", "log-servfail: no", "log-servfail: yes"},
		{"local actions logged", "log-local-actions: no", "log-local-actions: yes"},
		{"tag queryreply logged", "log-tag-queryreply: no", "log-tag-queryreply: yes"},
		{"validator log level raised", "val-log-level: 0", "val-log-level: 2"},
		{"syslog on", "use-syslog: no", "use-syslog: yes"},
		{"log file moved", `logfile: "/dev/null"`, `logfile: ""`},
		{"a later duplicate verbosity", "verbosity: 0\n", "verbosity: 0\n    verbosity: 2\n"},
		{"a missing line", "log-replies: no\n", ""},
		{"a dnstap clause", "verbosity: 0\n", "verbosity: 0\n    dnstap:\n"},
		{"dnstap on", "verbosity: 0\n", "verbosity: 0\n    dnstap-enable: yes\n"},
		{"dnstap logs client queries", "verbosity: 0\n", "verbosity: 0\n    dnstap-log-client-query-messages: yes\n"},
		{"an include", "verbosity: 0\n", "verbosity: 0\n    include: /etc/unbound/more.conf\n"},
		{"an include of a glob", "verbosity: 0\n", "verbosity: 0\n    include-toplevel: /etc/unbound/*.conf\n"},
	} {
		if !strings.Contains(conf, c.from) {
			t.Fatalf("%s: the template has no %q", c.name, c.from)
		}
		if p := loggingProblems(strings.Replace(conf, c.from, c.to, 1)); len(p) == 0 {
			t.Errorf("%s: the pin passed", c.name)
		}
	}
}
