package pkgcheck

import "testing"

// Each case is a change to the packaging that would give the agent a way to install something, or would
// leave the node unable to upgrade or to go back (p7-admin-ops 10.3); the check must name it.
func TestUpgradeUnitMutantsAreFound(t *testing.T) {
	const rollbackSteps = "\tquiesce\n\tplain_dirs\n\tapply_binaries\n\tapply_dirs\n\tclean_spool\n\tapply_files\n\treset_unbound_conf\n"
	cases := []struct {
		name, file, from, to, want string
	}{
		{"the path unit watches another file", "systemd/ctrlz-upgrade.path", "PathExists=/var/lib/ctrlz/upgrade/request", "PathExists=/var/lib/ctrlz/upgrade", "must watch"},
		{"the path unit does not watch the note of a cut run", "systemd/ctrlz-upgrade.path", "PathExists=/var/lib/ctrlz-upgrade/inflight\n", "", "must watch"},
		{"the path unit watches one file more", "systemd/ctrlz-upgrade.path", "PathExists=/var/lib/ctrlz-upgrade/inflight\n", "PathExists=/var/lib/ctrlz-upgrade/inflight\nPathExists=/etc/passwd\n", "must watch"},
		{"the unit may be killed in the middle of a rollback", "systemd/ctrlz-upgrade.service", "TimeoutStopSec=15min\n", "", "TimeoutStopSec"},
		{"the path unit starts another unit", "systemd/ctrlz-upgrade.path", "Unit=ctrlz-upgrade.service", "Unit=ctrlz-dns.service", "nothing else"},
		{"the path unit makes the directory", "systemd/ctrlz-upgrade.path", "MakeDirectory=no", "MakeDirectory=yes", "must not make"},
		{"the path unit also watches changes", "systemd/ctrlz-upgrade.path", "MakeDirectory=no", "MakeDirectory=no\nPathChanged=/var/lib/ctrlz/upgrade", "not part of the design"},
		{"the path unit is not enabled", "systemd/ctrlz-upgrade.path", "[Install]\nWantedBy=multi-user.target\n", "", "must be enabled"},
		{"the unit is the agent's", "systemd/ctrlz-upgrade.service", "User=root", "User=ctrlz-agent", "root's"},
		{"the unit is not a oneshot", "systemd/ctrlz-upgrade.service", "Type=oneshot", "Type=simple", "oneshot"},
		{"the unit runs another command", "systemd/ctrlz-upgrade.service", "ctrlz-node upgrade-unit", "ctrlz-node upgrade-unit --anything", "must run exactly"},
		{"a pre-start command", "systemd/ctrlz-upgrade.service", "[Service]\n", "[Service]\nExecStartPre=/bin/true\n", "ExecStartPre"},
		{"a start limit of systemd's", "systemd/ctrlz-upgrade.service", "StartLimitIntervalSec=0", "StartLimitIntervalSec=1h", "StartLimitIntervalSec"},
		{"the unit is wanted by another target", "systemd/ctrlz-upgrade.service", "WantedBy=multi-user.target\n", "WantedBy=sockets.target\n", "wanted by multi-user.target"},
		{"the unit no longer resumes at boot", "systemd/ctrlz-upgrade.service", "[Install]\n", "", "wanted by multi-user.target"},
		{"the unit starts at boot with nothing to do", "systemd/ctrlz-upgrade.service", "ConditionPathExists=|/var/lib/ctrlz-upgrade/inflight\n", "", "must start only for a request"},
		{"the unit starts for anything", "systemd/ctrlz-upgrade.service", "ConditionPathExists=|/var/lib/ctrlz/upgrade/request\n", "ConditionPathExists=|/var/lib/ctrlz/upgrade/request\nConditionPathExists=|/etc/passwd\n", "must start only for a request"},
		{"no longer timeout", "systemd/ctrlz-upgrade.service", "TimeoutStartSec=30min\n", "", "TimeoutStartSec"},
		{"the service forgotten by files.conf", "files.conf", "systemd/ctrlz-upgrade.service /etc/systemd/system/ctrlz-upgrade.service 0644\n", "", "in no list"},
		{"the path unit forgotten by files.conf", "files.conf", "systemd/ctrlz-upgrade.path /etc/systemd/system/ctrlz-upgrade.path 0644\n", "", "in no list"},
		{"the request directory open to the group", "dirs.conf", "/var/lib/ctrlz/upgrade ctrlz-agent ctrlz 0700", "/var/lib/ctrlz/upgrade ctrlz-agent ctrlz 0750", "must be ctrlz-agent ctrlz 0700"},
		{"the request directory is dns's", "dirs.conf", "/var/lib/ctrlz/upgrade ctrlz-agent ctrlz 0700", "/var/lib/ctrlz/upgrade ctrlz-dns ctrlz 0700", "must be ctrlz-agent ctrlz 0700"},
		{"the request directory forgotten", "dirs.conf", "/var/lib/ctrlz/upgrade ctrlz-agent ctrlz 0700\n", "", "must be ctrlz-agent ctrlz 0700"},
		{"the kept copies listable by the group", "dirs.conf", "/var/lib/ctrlz-upgrade/node root root 0700", "/var/lib/ctrlz-upgrade/node root root 0750", "must be root root 0700"},
		{"the upgrade directory writable by the group", "dirs.conf", "/var/lib/ctrlz-upgrade root ctrlz 0710", "/var/lib/ctrlz-upgrade root ctrlz 0770", "must be root ctrlz 0710"},
		{"polkit lets the agent start the unit", "polkit/50-ctrlz-agent.rules", `"chrony.service"`, `"chrony.service", "ctrlz-upgrade.service"`, "units are"},
		{"rollback installs packages", "install/apply.sh", rollbackSteps, "\tapply_packages\n" + rollbackSteps, "rollback mode must not run apply_packages"},
		{"rollback creates accounts", "install/apply.sh", rollbackSteps, "\tapply_accounts\n" + rollbackSteps, "rollback mode must not run apply_accounts"},
		{"rollback writes the identity", "install/apply.sh", rollbackSteps, "\tapply_identity\n" + rollbackSteps, "must not run apply_identity"},
		{"rollback keeps a copy", "install/apply.sh", rollbackSteps, "\tkeep_copy\n" + rollbackSteps, "must not run keep_copy"},
		{"rollback writes the floor", "install/apply.sh", "write_version /etc/ctrlz/versions/node.running \"$VERSION\"\n\t[ ! -L", "write_version /etc/ctrlz/versions/node \"$VERSION\"\n\t[ ! -L", "must not write the floor"},
		{"rollback restarts no service", "install/apply.sh", "\tapply_kernel\n\tapply_services\n\tapply_rollback_version", "\tapply_kernel\n\tapply_rollback_version", "must run apply_services"},
		{"apply.sh has no rollback mode", "install/apply.sh", "if [ \"$MODE\" = rollback ]; then\n\t# The accounts", "if [ \"$MODE\" = nothing ]; then\n\t# The accounts", "no rollback mode"},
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
