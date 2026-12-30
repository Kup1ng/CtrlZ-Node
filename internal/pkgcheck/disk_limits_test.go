package pkgcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ctrlz-dns cannot fill the state disk outside the spool caps. Mutations caught: a line removed
// from the unit or from dnsDiskLimits, a list that drops one of its names, the filter turned
// into an allow list, a refusal that kills the unit instead of failing the call, a second line
// that takes a limit back, and apply.sh no longer clearing what an older dns left.
func TestDNSDiskLimitsAreChecked(t *testing.T) {
	const unit = "systemd/ctrlz-dns.service"
	cases := []struct{ name, from, to, want string }{
		{"/var/tmp open", "InaccessiblePaths=/tmp /var/tmp ", "InaccessiblePaths=/tmp ", "InaccessiblePaths"},
		{"/dev/shm open", " /dev/shm -/dev/mqueue", " -/dev/mqueue", "InaccessiblePaths"},
		{"the host's message queues and shared memory", "PrivateIPC=yes\n", "", "PrivateIPC"},
		{"mkdir allowed", "SystemCallFilter=~mkdir mkdirat ", "SystemCallFilter=~mkdirat ", "SystemCallFilter"},
		{"reserved blocks by ioctl", "fallocate ioctl ", "fallocate ", "SystemCallFilter"},
		{"an allow list", "SystemCallFilter=~", "SystemCallFilter=", "SystemCallFilter"},
		{"a second line that allows again", "LimitFSIZE=8M\n", "LimitFSIZE=8M\nSystemCallFilter=mkdir\n", "SystemCallFilter"},
		{"a kill for the call", "SystemCallErrorNumber=EPERM\n", "", "SystemCallErrorNumber"},
		{"no file size limit", "LimitFSIZE=8M\n", "", "LimitFSIZE"},
		{"a later limit that wins", "LimitFSIZE=8M\n", "LimitFSIZE=8M\nLimitFSIZE=infinity\n", "LimitFSIZE"},
	}
	for _, c := range cases {
		root := copyTree(t)
		mutate(t, root, unit, c.from, c.to)
		if fs := Check(root); !hasFinding(fs, c.want) {
			t.Errorf("%s: no finding mentioning %q; got %v", c.name, c.want, toStrings(fs))
		}
	}
}

// No service that holds clients or keys is swapped, and proxy and block can write neither the
// state disk through their temporary directories nor shared memory. Mutations caught:
// MemorySwapMax removed or raised in a unit, the rule removed from checkUnits, an Unbound
// left out of its list, and a temporary
// directory, /dev/shm or PrivateIPC opened again in proxy or block.
func TestNoSwapAndNoSharedMemoryIsChecked(t *testing.T) {
	for _, n := range []string{"ctrlz-agent", "ctrlz-block", "ctrlz-dns", "ctrlz-proxy", "ctrlz-unbound", "ctrlz-unbound-free", "ctrlz-xrayctl", "ctrlz-xray@"} {
		for _, to := range []string{"", "MemorySwapMax=1G\n"} {
			root := copyTree(t)
			mutate(t, root, "systemd/"+n+".service", "MemorySwapMax=0\n", to)
			if fs := Check(root); !hasFinding(fs, n+": MemorySwapMax") {
				t.Errorf("%s, %q: no finding; got %v", n, to, toStrings(fs))
			}
		}
	}
	for _, n := range []string{"ctrlz-block", "ctrlz-proxy"} {
		for _, c := range [][3]string{
			{" /tmp /var/tmp ", " /var/tmp ", "/tmp and /var/tmp"},
			{" /tmp /var/tmp ", " /tmp ", "/tmp and /var/tmp"},
			{" /dev/shm ", " ", "/dev/shm must be inaccessible"},
			{"PrivateIPC=yes\n", "", "/dev/shm must be inaccessible"},
		} {
			root := copyTree(t)
			mutate(t, root, "systemd/"+n+".service", c[0], c[1])
			if fs := Check(root); !hasFinding(fs, c[2]) {
				t.Errorf("%s, %q to %q: no finding; got %v", n, c[0], c[1], toStrings(fs))
			}
		}
	}
}

// The upgrade paths of apply.sh both clear the spool; the container test runs one of them for
// real. Mutation caught: the call dropped from the install and upgrade path or from rollback.
func TestApplyClearsTheSpoolInEveryMode(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(realPackaging, "install", "apply.sh"))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for _, l := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(l) == "clean_spool" {
			calls++
		}
	}
	if calls != 2 {
		t.Fatalf("apply.sh calls clean_spool %d times, want 2: rollback, and install or upgrade", calls)
	}
}
