package pkgcheck

import (
	"regexp"
	"strings"
)

// The node's own upgrade (p7-admin-ops 10.3): two units and the request directory. What the install must
// guarantee about them, in one place. The agent has no install right (R16), so what is checked is that
// the only thing it can do is write a small file in a directory only it owns, and that everything that
// reads the file is root's and starts only the one unit.
const (
	upgradeRequestDir = "/var/lib/ctrlz/upgrade"
	upgradeKeepDir    = "/var/lib/ctrlz-upgrade"
	upgradeExec       = "/usr/local/bin/ctrlz-node upgrade-unit"
)

// UpgradeUnits are the two units of the node's self-upgrade, in files.conf and enabled by apply.sh.
var UpgradeUnits = []string{"ctrlz-upgrade.path", "ctrlz-upgrade.service"}

func checkUpgradeUnits(path, service string, dirs []Dir, bad func(string, ...any)) {
	p, s := ParseUnit(path), ParseUnit(service)
	one := func(u Unit, name, key string) string {
		v, ok := u.One(key)
		if !ok {
			bad("%s: %s is set more than once", name, key)
		}
		return v
	}
	// The request starts the unit for an upgrade; the note of a cut run starts it again at once when the
	// unit was stopped or killed before it finished, which otherwise waits for the next boot.
	watched := map[string]bool{}
	for _, w := range p["Path.PathExists"] {
		watched[w] = true
	}
	if len(p["Path.PathExists"]) != 2 || !watched[upgradeRequestDir+"/request"] || !watched[upgradeKeepDir+"/inflight"] {
		bad("ctrlz-upgrade.path must watch %s/request and %s/inflight and nothing else", upgradeRequestDir, upgradeKeepDir)
	}
	for _, k := range []string{"Path.PathChanged", "Path.PathModified", "Path.DirectoryNotEmpty", "Path.PathExistsGlob"} {
		if len(p[k]) > 0 {
			bad("ctrlz-upgrade.path: %s is not part of the design", k)
		}
	}
	if one(p, "ctrlz-upgrade.path", "Path.Unit") != "ctrlz-upgrade.service" {
		bad("ctrlz-upgrade.path must start ctrlz-upgrade.service and nothing else")
	}
	if v := one(p, "ctrlz-upgrade.path", "Path.MakeDirectory"); v == "yes" || v == "true" || v == "1" {
		bad("ctrlz-upgrade.path must not make the request directory: it would be made as root")
	}

	if one(s, "ctrlz-upgrade.service", "Service.Type") != "oneshot" {
		bad("ctrlz-upgrade.service must be a oneshot")
	}
	if one(s, "ctrlz-upgrade.service", "Service.User") != "root" {
		bad("ctrlz-upgrade.service is root's: the upgrade installs the node")
	}
	if one(s, "ctrlz-upgrade.service", "Service.ExecStart") != upgradeExec {
		bad("ctrlz-upgrade.service must run exactly %q", upgradeExec)
	}
	for _, k := range []string{"Service.ExecStartPre", "Service.ExecStartPost", "Service.ExecStop", "Service.ExecReload", "Service.EnvironmentFile"} {
		if len(s[k]) > 0 {
			bad("ctrlz-upgrade.service: %s is not part of the design", k)
		}
	}
	// Root's program takes one variable from its unit, the one that keeps a crash quiet, and no
	// other: an environment is a way to change what it runs.
	checkQuietCrash("ctrlz-upgrade.service", s, bad)
	if w := s.Words("Service.Environment"); len(w) != 1 || w[0] != quietCrash {
		bad("ctrlz-upgrade.service: Environment must be %s alone, is %q", quietCrash, w)
	}
	// The unit counts its own starts (10 an hour). A start limit of systemd's, once hit, leaves the
	// path unit failed, and the node would never upgrade again.
	if one(s, "ctrlz-upgrade.service", "Unit.StartLimitIntervalSec") != "0" {
		bad("ctrlz-upgrade.service: StartLimitIntervalSec must be 0, the unit limits its own starts")
	}
	if one(s, "ctrlz-upgrade.service", "Service.LimitCORE") != "0" {
		bad("ctrlz-upgrade.service: LimitCORE must be 0")
	}
	if one(s, "ctrlz-upgrade.service", "Service.NoNewPrivileges") != "yes" {
		bad("ctrlz-upgrade.service: NoNewPrivileges must be yes")
	}
	// Two things start it: the path unit for a request, and the boot for a run that was cut (the note
	// inflight). The conditions make every other start a skipped one, so a boot with nothing to resume
	// runs nothing as root.
	if w := s["Install.WantedBy"]; len(w) != 1 || w[0] != "multi-user.target" {
		bad("ctrlz-upgrade.service must be wanted by multi-user.target and nothing else: it resumes a cut run at boot")
	}
	conds := map[string]bool{}
	for _, c := range s["Unit.ConditionPathExists"] {
		conds[c] = true
	}
	if len(conds) != 2 || !conds["|"+upgradeRequestDir+"/request"] || !conds["|"+upgradeKeepDir+"/inflight"] {
		bad("ctrlz-upgrade.service must start only for a request or for the note of a cut run (ConditionPathExists=|%s/request and |%s/inflight)", upgradeRequestDir, upgradeKeepDir)
	}
	if one(s, "ctrlz-upgrade.service", "Service.TimeoutStartSec") == "" {
		bad("ctrlz-upgrade.service needs a TimeoutStartSec above the default 90 s: apply.sh runs for minutes")
	}
	// A stop turns into a rollback on its own clock; systemd's default 90 s SIGKILL would end it between
	// the stop of the node's units and their start.
	if one(s, "ctrlz-upgrade.service", "Service.TimeoutStopSec") != "15min" {
		bad("ctrlz-upgrade.service needs TimeoutStopSec=15min: a rollback begun by a stop must be able to finish")
	}
	if len(p["Install.WantedBy"]) == 0 {
		bad("ctrlz-upgrade.path must be enabled")
	}

	by := map[string]Dir{}
	for _, d := range dirs {
		by[d.Path] = d
	}
	want := map[string][3]string{
		upgradeRequestDir:           {"ctrlz-agent", "ctrlz", "0700"},
		upgradeKeepDir:              {"root", "ctrlz", "0710"},
		upgradeKeepDir + "/node":    {"root", "root", "0700"},
		upgradeKeepDir + "/unbound": {"root", "root", "0700"},
	}
	for path, w := range want {
		d, ok := by[path]
		if !ok || d.Owner != w[0] || d.Group != w[1] || d.Mode != w[2] {
			bad("directory %s must be %s %s %s", path, w[0], w[1], w[2])
		}
	}
}

// reFloorWrite is a write of /etc/ctrlz/versions/node itself, as opposed to node.running.
var reFloorWrite = regexp.MustCompile(`versions/node[ "']`)

var reRollbackBlock = regexp.MustCompile(`(?s)if \[ "\$MODE" = rollback \]; then\n(.*?)\nfi\n`)

// checkRollbackMode holds the `rollback` mode of apply.sh to what the spec lets it do (p7-admin-ops
// 10.3 step 4): it installs binaries, units and files from the kept copy, and never packages, accounts, the
// identity (root.json, keys), the floor or a pruning of the kept copies.
func checkRollbackMode(apply string, bad func(string, ...any)) {
	// The first block of that shape only checks the arguments; the one that runs the steps is the one
	// that names apply_binaries.
	body := ""
	for _, m := range reRollbackBlock.FindAllStringSubmatch(apply, -1) {
		if strings.Contains(m[1], "apply_binaries") || strings.Contains(m[1], "quiesce") {
			body = m[1]
			break
		}
	}
	if body == "" {
		bad("apply.sh has no rollback mode (p7-admin-ops 10.3)")
		return
	}
	for _, step := range []string{"apply_packages", "apply_accounts", "apply_identity", "keep_copy", "prune_copies", "apply_version\n", "root.json", "keys"} {
		if strings.Contains(body, step) {
			bad("apply.sh: the rollback mode must not run %s", strings.TrimSpace(step))
		}
	}
	for _, step := range []string{"quiesce", "apply_binaries", "apply_files", "apply_services", "apply_rollback_version"} {
		if !strings.Contains(body, step) {
			bad("apply.sh: the rollback mode must run %s", step)
		}
	}
	// The one function that writes the version in a rollback writes node.running alone.
	i := strings.Index(apply, "apply_rollback_version() {")
	if i < 0 {
		bad("apply.sh has no apply_rollback_version")
		return
	}
	fn := apply[i:]
	if j := strings.Index(fn, "\n}\n"); j > 0 {
		fn = fn[:j]
	}
	if reFloorWrite.MatchString(fn) {
		bad("apply.sh: a rollback must not write the floor")
	}
	if !strings.Contains(fn, "node.running") {
		bad("apply.sh: a rollback must write node.running")
	}
}
