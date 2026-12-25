package pkgcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// goUnits are the unit files of packaging/systemd that run ctrlz-node, read from the
// directory and not from a list, so a unit added later is judged without being named here.
func goUnits(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(realPackaging, "systemd", "*.service"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		exec, _ := ParseUnit(string(b)).One("Service.ExecStart")
		name := strings.TrimSuffix(filepath.Base(f), ".service")
		if strings.HasPrefix(exec, nodeBinary+" ") && !xrayUnits[name] {
			out = append(out, name)
		}
	}
	return out
}

// Every Go service of the node keeps a crash's frames out of the journal, and the check
// sees each way of losing that. Mutations caught: the line removed from a unit, the rule
// removed from checkUnits or from the upgrade unit's check, a rule that accepts any value
// or only looks at the first Environment line, and a new Go unit that unitNames forgets.
func TestEveryGoUnitKeepsACrashQuiet(t *testing.T) {
	names := goUnits(t)
	want := []string{"ctrlz-agent", "ctrlz-block", "ctrlz-dns", "ctrlz-proxy", "ctrlz-upgrade"}
	if !sameSet(names, want) {
		t.Fatalf("the Go units are %v, want %v: a new one needs %s and a check that sees it", names, want, quietCrash)
	}
	line := "Environment=" + quietCrash + "\n"
	cases := []struct{ name, from, to, want string }{
		{"the line removed", line, "", quietCrash},
		{"another level", line, "Environment=GOTRACEBACK=crash\n", quietCrash},
		{"a later line that wins", line, line + "Environment=GOTRACEBACK=all\n", quietCrash},
		{"the same line reset", line, line + "Environment=\n", quietCrash},
		{"a file that overrides it", line, line + "EnvironmentFile=-/etc/default/ctrlz\n", "EnvironmentFile"},
		{"unset again", line, line + "UnsetEnvironment=GOTRACEBACK\n", "UnsetEnvironment"},
	}
	for _, n := range names {
		for _, c := range cases {
			root := copyTree(t)
			mutate(t, root, "systemd/"+n+".service", c.from, c.to)
			if fs := Check(root); !hasFinding(fs, c.want) {
				t.Errorf("%s, %s: no finding mentioning %q; got %v", n, c.name, c.want, toStrings(fs))
			}
		}
	}
}

// Every service that sees clients sends standard error nowhere and keeps standard output, where
// its own lines go. Mutations caught: the line removed or turned to the journal, a later line
// that wins, standard output lost with it, and the rule removed from checkUnits.
func TestAServiceThatSeesClientsDropsStandardError(t *testing.T) {
	cases := []struct{ name, from, to, want string }{
		{"the line removed", "StandardError=null\n", "", "StandardError"},
		{"to the journal", "StandardError=null", "StandardError=journal", "StandardError"},
		{"a later line that wins", "StandardError=null\n", "StandardError=null\nStandardError=inherit\n", "StandardError"},
		{"the node's own lines lost", "StandardOutput=journal", "StandardOutput=null", "StandardOutput"},
	}
	for _, n := range []string{"ctrlz-agent", "ctrlz-block", "ctrlz-dns", "ctrlz-proxy"} {
		for _, c := range cases {
			root := copyTree(t)
			mutate(t, root, "systemd/"+n+".service", c.from, c.to)
			if fs := Check(root); !hasFinding(fs, c.want) {
				t.Errorf("%s, %s: no finding mentioning %q; got %v", n, c.name, c.want, toStrings(fs))
			}
		}
	}
}

// The two Xray units are left out only while their standard error goes nowhere.
func TestAnXrayUnitIsLeftOutOnlyWhileItsStderrIsNull(t *testing.T) {
	for n := range xrayUnits {
		root := copyTree(t)
		mutate(t, root, "systemd/"+n+".service", "StandardError=null", "StandardError=journal")
		if fs := Check(root); !hasFinding(fs, "StandardError must be null") {
			t.Errorf("%s: no finding; got %v", n, toStrings(fs))
		}
	}
}

// ctrlz-dns has a ceiling as a share of the host and a soft limit of its collector below
// it. Mutations caught: the ceiling removed, turned off or made a number that a busy node
// reaches, the soft limit at or above the ceiling, and apply.sh no longer writing it.
func TestDNSMemoryCeilingIsChecked(t *testing.T) {
	const unit, apply = "systemd/ctrlz-dns.service", "install/apply.sh"
	cases := []struct{ name, file, from, to, want string }{
		{"no ceiling", unit, "MemoryMax=75%\n", "", "MemoryMax"},
		{"no ceiling at all", unit, "MemoryMax=75%", "MemoryMax=infinity", "MemoryMax"},
		{"a fixed number", unit, "MemoryMax=75%", "MemoryMax=4G", "MemoryMax"},
		{"a soft limit above the ceiling", apply, "DNS_GOMEMLIMIT_PERCENT=60", "DNS_GOMEMLIMIT_PERCENT=90", "DNS_GOMEMLIMIT_PERCENT"},
		{"a soft limit at the ceiling", apply, "DNS_GOMEMLIMIT_PERCENT=60", "DNS_GOMEMLIMIT_PERCENT=75", "DNS_GOMEMLIMIT_PERCENT"},
		{"no soft limit", apply, "DNS_GOMEMLIMIT_PERCENT=60", "DNS_GOMEMLIMIT_PERCENT=0", "DNS_GOMEMLIMIT_PERCENT"},
		{"the drop-in never written", apply, "\tput_dns_memory_limit\n", "", "drop-in"},
		{"the drop-in of another unit", apply, ">/etc/systemd/system/ctrlz-dns.service.d/10-limits.conf", ">/etc/systemd/system/ctrlz-proxy.service.d/10-limits.conf", "drop-in"},
	}
	for _, c := range cases {
		root := copyTree(t)
		mutate(t, root, c.file, c.from, c.to)
		if fs := Check(root); !hasFinding(fs, c.want) {
			t.Errorf("%s: no finding mentioning %q; got %v", c.name, c.want, toStrings(fs))
		}
	}
}
