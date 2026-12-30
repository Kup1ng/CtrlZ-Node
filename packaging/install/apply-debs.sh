#!/bin/sh
# apply-debs.sh installs the .deb set of an `unbound` or `os_debs` bundle that ctrlz-verify has
# already verified, and puts a set back (p6-ops 7.3). One caller runs it, and nobody else:
#
#   ctrlz-node upgrade unbound|os    apply-debs.sh unbound|os --stage DIR
#                                    apply-debs.sh rollback   --stage DIR   (the kept set)
#
# `unbound` and `rollback` take one more pair, `--before FILE`. `unbound` writes there, just before
# it asks apt to install, one line per owned package: the version it hands to apt, or "-" for a
# package it leaves alone. `rollback` then puts back only a package the failed run can have left
# changed: one now at exactly the version that was handed, or one that dpkg holds half installed. A
# run that failed before apt started (a dry run that does not resolve, a refused floor) leaves no
# record and so puts nothing back. A package at any other version is not the run's work (the host's
# own apt brought it to a newer revision while this run waited for the dpkg lock) and is never taken
# down to the kept set. The command may add lines for what earlier runs of an unfinished upgrade
# handed to apt, and any of a package's versions then counts.
#
# DIR is a root-owned copy of the bundle whose every file matched the signed manifest. The script is
# in the bundle, so it is itself under the signature, as apply.sh is for the node bundle.
#
# What it must never do: reach the network (apt's package sources are switched off and curl is not
# used), remove a package, or move a package the kind does not own. It writes nothing but what dpkg
# writes for the packages it installs and, when the real run of apt fails, the whole output of that
# run to $APT_LOG.
#
# `os` is also what `ctrlz os upgrade` runs on the panel host, so what an operator needs to tell one
# failure from another and to repair the host is said here, once, and ends in an exit code of its own
# (p6-ops 7.3). Every other failure is exit 1. The lines "ctrlz-install:   sudo ..." are commands for
# the operator, in the order to run them; this script runs none of them.
#   10  dpkg was left interrupted by something earlier; nothing was installed
#   11  a package the set would upgrade is held; nothing was changed
#   12  the set needs a package the host does not have; nothing was changed
#   13  the host is newer than the set in a package the set depends on; nothing was changed
#   14  a maintainer script failed while installing; the host is partly upgraded
#   15  the install did not finish for another reason; the host may be partly upgraded
# The files a printed command names are only those the broken packages need, closed over their
# dependencies and over what the host's packages need of them. Following the commands breaks nothing
# that is whole and moves nothing to an older version; where the set cannot do that, no file is named.
set -eu
umask 022
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

# The oldest Ubuntu 24.04 unbound revision that carries the DNSBomb fix, the same floor as apply.sh
# and the agent's start check (p4-nodes 7.3).
UNBOUND_FLOOR='1.19.2-1ubuntu3.1'
# The key tag of the root KSK in use (KSK-2024). A dns-root-data without it would leave the node with
# a trust anchor that does not validate the root zone (p6-ops 8.1).
ROOT_TAG=38696
# The three packages that `unbound` and `rollback` own, and that `os` may not touch: they change
# only with a check of the running process and a way back, which `os` does not have.
OWNED='unbound libunbound8 dns-root-data'

die() {
	printf 'ctrlz-install: %s\n' "$*" >&2
	exit 1
}

EXIT_INTERRUPTED=10
EXIT_HELD=11
EXIT_MISSING=12
EXIT_NEWER=13
EXIT_SCRIPT=14
EXIT_INSTALL=15

# say is a line for the operator; fix is a command for the operator to run. Neither runs anything.
# A terminal that is gone must not end the run: under `set -e` a line that cannot be written would
# stop it before the log is kept and with the wrong exit code.
say() {
	printf 'ctrlz-install: %s\n' "$*" >&2 || true
}
fix() {
	printf 'ctrlz-install:   sudo %s\n' "$*" >&2 || true
}

# apt never reads a package source: only the bundle's own .deb files are installed. With no source
# list apt has no index to download from. Purge and AutomaticRemove are pinned off as in apply.sh: an
# administrator's apt.conf.d must not turn the dry run's "Remv" into "Purg" or take packages the
# bundle never named.
APT_OPTS="-o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=/dev/null -o APT::Get::Purge=false -o APT::Get::AutomaticRemove=false"

# The policy-rc.d that keeps a maintainer script from starting or stopping a service while dpkg
# runs. The distribution's own unbound.service is masked on a node, and chrony restarts through the
# command that called this. It expires by itself after an hour, so a SIGKILL cannot leave a node
# that refuses every later security restart (p4n-W5c-r4-5).
PRC=/usr/sbin/policy-rc.d
PRC_MARK='# ctrlz-install: no service starts while the packages install'

hold_services() {
	if [ -e "$PRC" ] || [ -L "$PRC" ]; then
		if ! grep -qF "$PRC_MARK" "$PRC" 2>/dev/null && [ ! -e "$PRC.ctrlz-saved" ]; then
			mv "$PRC" "$PRC.ctrlz-saved"
		fi
	fi
	printf '#!/bin/sh\n%s\n[ $(( $(date +%%s) - %s )) -lt 3600 ] || exit 0\nexit 101\n' "$PRC_MARK" "$(date +%s)" >"$PRC.new"
	chmod 0755 "$PRC.new"
	mv -f "$PRC.new" "$PRC"
}

release_services() {
	if [ -f "$PRC" ] && grep -qF "$PRC_MARK" "$PRC" 2>/dev/null; then
		rm -f "$PRC"
	fi
	if [ ! -e "$PRC" ] && [ -e "$PRC.ctrlz-saved" ]; then
		mv "$PRC.ctrlz-saved" "$PRC"
	fi
	return 0
}

# The temporary files of the run, removed on every exit.
TMPFILES=
cleanup() {
	rc=$?
	trap - EXIT
	trap '' HUP INT TERM
	# shellcheck disable=SC2086
	[ -z "$TMPFILES" ] || rm -f $TMPFILES
	release_services || true
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
# A dropped SSH session leaves a pipe with no reader: a write to it then fails instead of killing the
# run. Caught, not ignored, so apt, dpkg and the maintainer scripts get the default again.
trap : PIPE

[ "$(id -u)" = 0 ] || die 'must run as root'
USAGE='usage: apply-debs.sh unbound|os|rollback --stage DIR [--before FILE]'
[ $# -eq 3 ] || [ $# -eq 5 ] || die "$USAGE"
MODE=$1
[ "$2" = --stage ] || die "$USAGE"
STAGE=$3
BEFORE=
if [ $# -eq 5 ]; then
	[ "$4" = --before ] || die "$USAGE"
	case $5 in /*) ;; *) die 'the before file must be an absolute path' ;; esac
	BEFORE=$5
fi
case $MODE in unbound | os | rollback) ;; *) die 'unknown mode' ;; esac
# Where the output of a failed run of apt stays. A maintainer script's reason is often far above the
# last lines, and the temporary files of the run are removed when it ends. One file for each mode:
# the rollback that follows a failed `unbound` install must not write over its reason.
APT_LOG=/var/log/ctrlz-apt-$MODE.log
[ -z "$BEFORE" ] || [ "$MODE" != os ] || die 'os takes no before file'
[ -d "$STAGE" ] || die 'no staging directory'
# apt installs a local file only by an absolute path.
case $STAGE in /*) ;; *) die 'the staging directory must be an absolute path' ;; esac
[ -d "$STAGE/debs" ] && [ ! -L "$STAGE/debs" ] || die 'the bundle holds no packages'

# installed_version PKG prints the installed version, or nothing when dpkg holds no installed copy.
installed_version() {
	if [ "$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null)" = installed ]; then
		dpkg-query -W -f='${Version}' "$1"
	fi
}

# pkg_state PKG prints dpkg's state word for PKG (installed, half-configured, unpacked, ...), or
# nothing when dpkg has never heard of it.
pkg_state() {
	dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null || true
}

# was_handed PKG VERSION: the record names VERSION as handed to apt for PKG. A package can have
# several lines: the command adds what earlier runs of an unfinished upgrade handed over. The two
# functions read into names of their own: the loop that calls them holds p and v.
was_handed() {
	while read -r rp rv; do
		[ "$rp" != "$1" ] || [ "$rv" != "$2" ] || return 0
	done <"$BEFORE"
	return 1
}

# changed_by_run PKG: a line of the record names a version for PKG; "-" alone means left alone.
changed_by_run() {
	while read -r rp rv; do
		[ "$rp" != "$1" ] || [ "$rv" = - ] || return 0
	done <"$BEFORE"
	return 1
}

# wait_dpkg_lock waits (at most DPKG_LOCK_WAIT seconds) until no other apt or dpkg holds the frontend
# lock, so that what the script reads of the host just after it is what apt sees when it takes the
# lock itself. The host's own unattended upgrade is the usual holder, and it can bring a package to a
# newer revision while this run waits. When the lock stays held the run stops: judging the host while
# another apt changes it is what this wait exists to avoid, and in `unbound` mode nothing has been
# recorded or installed yet. apt and dpkg take the lock with fcntl(F_SETLK) record locks, which
# flock(1) and flock(2) never conflict with on Linux, so the test is one non-blocking fcntl lock
# taken the same way (perl-base is Essential) and let go at once. The struct is the Linux layout of
# amd64 and arm64 (the same one the installtest scenario holds the lock with). Exit 0 of the helper:
# free; 1: held; anything else: it could not tell.
DPKG_LOCK_WAIT=300
wait_dpkg_lock() {
	[ -e /var/lib/dpkg/lock-frontend ] || return 0
	command -v perl >/dev/null 2>&1 || die 'perl is missing, so the package lock cannot be tested'
	n=0
	while :; do
		rc=0
		perl -e 'use Fcntl; open(F, ">>", $ARGV[0]) or exit 2; my $l = pack("ssx4qqix4", F_WRLCK, 0, 0, 0, 0); fcntl(F, F_SETLK, $l) and exit 0; exit(($!{EAGAIN} || $!{EACCES}) ? 1 : 2)' /var/lib/dpkg/lock-frontend 2>/dev/null || rc=$?
		case $rc in
		0) return 0 ;;
		1) ;;
		*) die 'the package lock could not be tested' ;;
		esac
		n=$((n + 1))
		if [ "$n" -ge "$DPKG_LOCK_WAIT" ]; then
			case $MODE in
			rollback) die "another apt or dpkg run held the package lock for ${DPKG_LOCK_WAIT} s: the put-back could not judge the host and changed nothing" ;;
			*) die "another apt or dpkg run holds the package lock (waited ${DPKG_LOCK_WAIT} s): nothing was installed, try again later" ;;
			esac
		fi
		sleep 1
	done
}

is_owned() {
	for o in $OWNED; do
		[ "$o" != "$1" ] || return 0
	done
	return 1
}

# Every .deb of the bundle, by name, kept as a list of "package version path" lines in $SET. A file
# that does not read as a package stops the run.
SET=$(mktemp "${TMPDIR:-/tmp}/ctrlz-debs.XXXXXX")
TMPFILES=$SET
for f in "$STAGE"/debs/*.deb; do
	[ -e "$f" ] || die 'the bundle holds no packages'
	[ -f "$f" ] && [ ! -L "$f" ] || die 'a package of the bundle is not a regular file'
	pkg=$(dpkg-deb --field "$f" Package) && ver=$(dpkg-deb --field "$f" Version) || die 'a package of the bundle cannot be read'
	printf '%s %s %s\n' "$pkg" "$ver" "$f" >>"$SET"
done
[ -s "$SET" ] || die 'the bundle holds no packages'

# has_pkg PKG: the set holds a package of that name.
has_pkg() {
	while read -r p _ _; do
		[ "$p" != "$1" ] || return 0
	done <"$SET"
	return 1
}

# set_entry PKG prints "version path" of the package of that name in the set.
set_entry() {
	while read -r sp sv sf; do
		[ "$sp" != "$1" ] || {
			printf '%s %s\n' "$sv" "$sf"
			return 0
		}
	done <"$SET"
	return 1
}

# pkg_want PKG prints dpkg's selection word for PKG (install, hold, deinstall, purge).
pkg_want() {
	dpkg-query -W -f='${db:Status-Want}' "$1" 2>/dev/null || true
}

# The plan is what a printed command installs: "package version path" lines of the set in $PLAN. The
# helpers below read into names of their own, since their callers are loops over the same files.

# plan_version PKG prints the version the plan installs, or fails when the plan does not hold PKG.
plan_version() {
	while read -r qp qv _; do
		[ "$qp" != "$1" ] || {
			printf '%s\n' "$qv"
			return 0
		}
	done <"$PLAN"
	return 1
}

# provided_names reads Provides fields and prints the names they provide.
provided_names() {
	tr ',' '\n' | sed -n 's/^ *\([a-z0-9][a-z0-9+.-]*\).*/\1/p'
}

# new_plan empties the plan, and $ROOTS with it, and reads the host once: $PRESENT gets "package
# version" of every package whose files are on disk (dpkg holds it in any state but not-installed and
# config-files), $PROVIDED the virtual names those provide. A set can ask thousands of times, and
# each dpkg-query reads the whole status file.
new_plan() {
	: >"$PLAN"
	: >"$ROOTS"
	: >"$PRESENT"
	: >"$SCAN"
	dpkg-query -W -f='${db:Status-Status} ${Package} ${Version} ${Provides}\n' >"$WORK"
	while read -r ps pp pv pr; do
		case $ps in not-installed | config-files) continue ;; esac
		printf '%s %s\n' "$pp" "$pv" >>"$PRESENT"
		printf '%s\n' "$pr" >>"$SCAN"
	done <"$WORK"
	provided_names <"$SCAN" >"$PROVIDED"
}

# present_version PKG prints the version of PKG that is on disk, or nothing. Only after new_plan.
present_version() {
	while read -r hp hw; do
		[ "$hp" != "$1" ] || {
			printf '%s\n' "$hw"
			return 0
		}
	done <"$PRESENT"
}

# plan_add PKG appends the set's package PKG to the plan, once.
plan_add() {
	! plan_version "$1" >/dev/null || return 0
	while read -r ap av af; do
		[ "$ap" != "$1" ] || {
			printf '%s %s %s\n' "$ap" "$av" "$af" >>"$PLAN"
			dpkg-deb --field "$af" Provides | provided_names >>"$PROVIDED"
			return 0
		}
	done <"$SET"
}

# plan_files prints the files of the plan, each after a space.
plan_files() {
	awk '{ printf " %s", $3 }' "$PLAN"
}

# clauses FILE FIELD writes to $CLAUSES one dependency of FIELD of the package FILE per line, its
# alternatives still separated by "|".
clauses() {
	{
		dpkg-deb --field "$1" "$2" | tr '\n' ' ' | tr ',' '\n'
		echo
	} >"$CLAUSES"
}

# parse_alt ALTERNATIVE reads "name[:arch] [(op version)]" into d, op and want.
parse_alt() {
	read -r d op want <<EOF || true
$(printf '%s\n' "$1" | sed -n 's/^ *\([a-z0-9][a-z0-9+.-]*\)\(:[a-z0-9]*\)\{0,1\} *\(( *\([<>=]*\) *\([^) ]*\) *)\)\{0,1\}.*/\1 \4 \5/p')
EOF
}

# satisfies VERSION OP WANT, with OP as a control file writes it (empty: any version).
satisfies() {
	[ -z "$2" ] || dpkg --compare-versions "$1" "$2" "$3"
}

# meet CLAUSE says what satisfies one dependency once the plan is installed. MEET is empty when the
# host or the plan does, the name of a package of the set that is not in the plan yet and would, or
# "!" when nothing here does. A file of the set that is older than the host's version never does,
# since dpkg would take it and undo the host's own update; PAST then says so.
meet() {
	MEET=
	PAST=
	printf '%s\n' "$1" | tr '|' '\n' >"$ALTS"
	while read -r alt; do
		parse_alt "$alt"
		[ -n "$d" ] || continue
		ev=$(plan_version "$d") || ev=$(present_version "$d")
		[ -z "$ev" ] || ! satisfies "$ev" "$op" "$want" || return 0
		! grep -qxF -- "$d" "$PROVIDED" || return 0
	done <"$ALTS"
	while read -r alt; do
		parse_alt "$alt"
		if [ -n "$d" ] && ! plan_version "$d" >/dev/null && entry=$(set_entry "$d") && satisfies "${entry%% *}" "$op" "$want"; then
			hv=$(present_version "$d")
			if [ -n "$hv" ] && dpkg --compare-versions "${entry%% *}" lt "$hv"; then
				PAST=" (this host has $d $hv, newer than the ${entry%% *} of the set)"
				continue
			fi
			MEET=$d
			return 0
		fi
	done <"$ALTS"
	MEET='!'
}

# close_plan adds to the plan every package of the set that a package of the plan needs and the host
# does not satisfy: a new dependency, or a sibling that has to move in step with it. The packages of
# $ROOTS are looked at too but not installed again: they are unpacked already and wait to be
# configured.
close_plan() {
	while :; do
		added=
		cat "$ROOTS" "$PLAN" >"$SCAN"
		while read -r _ _ xf; do
			for field in Pre-Depends Depends; do
				clauses "$xf" "$field"
				while read -r cl; do
					[ -n "$cl" ] || continue
					meet "$cl"
					case $MEET in '' | '!') ;; *)
						plan_add "$MEET"
						added=yes
						;;
					esac
				done <"$CLAUSES"
			done
		done <"$SCAN"
		[ -n "$added" ] || return 0
	done
}

# all_met FILE: every dependency of the package FILE is met once the plan is installed; UNMET names
# the first that is not.
all_met() {
	for field in Pre-Depends Depends; do
		clauses "$1" "$field"
		while read -r cl; do
			[ -n "$cl" ] || continue
			meet "$cl"
			[ -z "$MEET" ] || {
				UNMET=$cl
				return 1
			}
		done <"$CLAUSES"
	done
}

# prune_plan takes out of the plan every package with a dependency that nothing here meets: unpacking
# it would only break it. One that dpkg must have again ($MUST) stays. Its siblings that need a
# dropped one follow.
prune_plan() {
	while :; do
		dropped=
		cp "$PLAN" "$SCAN"
		while read -r xp _ xf; do
			! grep -qxF -- "$xp" "$MUST" || continue
			all_met "$xf" || {
				say "  $xp stays as it is: the set's version needs $UNMET, which what can be installed here does not meet$PAST"
				awk -v p="$xp" '$1 != p' "$PLAN" >"$WORK"
				cat "$WORK" >"$PLAN"
				dropped=yes
			}
		done <"$SCAN"
		[ -n "$dropped" ] || return 0
	done
}

# conflicting prints the first package on the host, outside the plan, that a package of the plan
# conflicts with: dpkg could remove it to make room.
conflicting() {
	while read -r _ _ xf; do
		clauses "$xf" Conflicts
		while read -r cl; do
			parse_alt "$cl"
			[ -n "$d" ] && ! plan_version "$d" >/dev/null || continue
			hv=$(present_version "$d")
			[ -z "$hv" ] || ! satisfies "$hv" "$op" "$want" || {
				printf '%s\n' "$d"
				return 0
			}
		done <"$CLAUSES"
	done <"$PLAN"
	return 1
}

# planned_file FILE: the plan installs this file.
planned_file() {
	while read -r _ _ qf; do
		[ "$qf" != "$1" ] || return 0
	done <"$PLAN"
	return 1
}

# unpacked_at_set PKG: PKG is broken and dpkg already holds the set's version of it, so no command
# unpacks it again and what it needs comes from its file in the set.
unpacked_at_set() {
	while read -r rq _ _; do
		[ "$rq" != "$1" ] || return 0
	done <"$ROOTS"
	return 1
}

# put_first STEP moves STEP to the front of $FIRST, adding it when it is not there.
put_first() {
	awk -v s="$1" 'BEGIN { print s } $0 != s' "$FIRST" >"$SCAN"
	cat "$SCAN" >"$FIRST"
}

# look_at FILE queues FILE for first_of_plan, at most four times: dependencies can form a cycle
# (Pre-Depends do not, Depends do), and no order of single installs satisfies one.
look_at() {
	[ "$(grep -cxF -- "$1" "$WORK")" -ge 4 ] || printf '%s\n' "$1" >>"$WORK"
}

# first_of_plan writes to $FIRST the steps that must come before the rest is unpacked, in order:
# "install FILE" or "configure NAME". dpkg checks Pre-Depends at unpack time against what is
# configured, so such a target is installed whole, or configured when it is unpacked already; what a
# step needs itself goes before it.
first_of_plan() {
	: >"$FIRST"
	awk '{ print $3 }' "$PLAN" >"$WORK"
	while read -r xf; do
		# A step is configured at once, so all it depends on must be configured too.
		fields=Pre-Depends
		if grep -qxF -- "install $xf" "$FIRST" || ! planned_file "$xf"; then
			fields='Pre-Depends Depends'
		fi
		for field in $fields; do
			clauses "$xf" "$field"
			while read -r cl; do
				printf '%s\n' "$cl" | tr '|' '\n' >"$ALTS"
				configured=
				target=
				waiting=
				while read -r alt; do
					parse_alt "$alt"
					[ -n "$d" ] || continue
					cv=$(installed_version "$d")
					[ -z "$cv" ] || ! satisfies "$cv" "$op" "$want" || configured=yes
					if pv=$(plan_version "$d"); then
						! satisfies "$pv" "$op" "$want" || {
							entry=$(set_entry "$d")
							target=${entry#* }
						}
					elif grep -qxF -- "$d" "$BROKEN_NAMES" && satisfies "$(present_version "$d")" "$op" "$want"; then
						waiting=$d
					fi
				done <"$ALTS"
				[ -z "$configured" ] || continue
				if [ -n "$target" ]; then
					put_first "install $target"
					look_at "$target"
				elif [ -n "$waiting" ]; then
					put_first "configure $waiting"
					if unpacked_at_set "$waiting"; then
						entry=$(set_entry "$waiting")
						look_at "${entry#* }"
					fi
				fi
			done <"$CLAUSES"
		done
	done <"$WORK"
}

# The plan is also checked from the other side, against the packages of the host that stay as they
# are: dpkg unpacks a new version without asking who needed the old one, and there is no apt here to
# refuse it. It goes by package names: a virtual name that a new version would stop providing is not
# looked for (the updates of one release do not drop names).

# read_host reads what every package of the host needs, breaks and conflicts with into $HOSTDEPS.
read_host() {
	dpkg-query -W -f='${db:Status-Status};${Package};${Version};${Pre-Depends};${Depends};${Breaks};${Conflicts}\n' >"$HOSTDEPS" || die 'the dependencies of the packages cannot be read'
}

# host_clauses writes to $AFFECTED the dependencies and Breaks of the host's packages that name a
# package which moves (one of the plan, or a broken one), one "package;need|break;clause" a line.
# Only these can be changed by the repair, and a server has thousands of others.
host_clauses() {
	{
		awk '{ print $1 }' "$PLAN"
		cat "$BROKEN_NAMES"
	} >"$NAMES"
	awk -F ';' -v names="$NAMES" '
		BEGIN { while ((getline n <names) > 0) moves[n] = 1 }
		$1 == "not-installed" || $1 == "config-files" { next }
		{
			for (f = 4; f <= 7; f++) {
				count = split($f, clause, ",")
				for (i = 1; i <= count; i++) {
					alts = split(clause[i], alt, "|")
					for (j = 1; j <= alts; j++) {
						n = alt[j]
						sub(/^[ \t]+/, "", n)
						sub(/[ \t(:].*$/, "", n)
						if (n in moves) {
							text = clause[i]
							sub(/^[ \t]+/, "", text)
							print $2 ";" (f <= 5 ? "need" : "break") ";" text
							break
						}
					}
				}
			}
		}' "$HOSTDEPS" >"$AFFECTED"
}

# newer_in_set PKG: the set holds a newer version of PKG than the host has.
newer_in_set() {
	ne=$(set_entry "$1") || return 1
	dpkg --compare-versions "${ne%% *}" gt "$(present_version "$1")"
}

# move_along PKG adds PKG to the plan when the set can move it along; `check_host grow` uses it.
move_along() {
	[ "$CHECK" = grow ] || return 1
	! plan_version "$1" >/dev/null && newer_in_set "$1" || return 1
	plan_add "$1"
	added=yes
}

# unmet_now CLAUSE: the host does not meet the dependency as it stands, whatever the plan does.
unmet_now() {
	kept_plan=$PLAN
	PLAN=/dev/null
	meet "$1"
	PLAN=$kept_plan
	[ -n "$MEET" ]
}

# coming_version PKG prints the version of the set that PKG ends with: the plan's, or that of a
# broken package already unpacked at it. It fails for a package that stays.
coming_version() {
	plan_version "$1" || { unpacked_at_set "$1" && present_version "$1"; }
}

# check_host grow adds to the plan each package of the host that the set can move along, when it
# needs the version another is leaving or breaks the one that is coming. check_host report changes
# nothing: it names what is left and sets BLOCKED when unpacking the plan would break what is whole.
check_host() {
	CHECK=$1
	host_clauses
	# Hundreds of packages say the same of libc6, and judging a clause starts several processes: the
	# lines are sorted by it and it is judged once, until the plan changes.
	sort -t ';' -k 3 -o "$AFFECTED" "$AFFECTED"
	judged=
	while IFS=';' read -r h kind cl; do
		! plan_version "$h" >/dev/null && ! unpacked_at_set "$h" || continue
		if [ "$kind" = need ]; then
			if [ "$cl" != "$judged" ]; then
				meet "$cl"
				judged=$cl
				unmet=$MEET
				past=$PAST
			fi
			[ -n "$unmet" ] || continue
		else
			parse_alt "$cl"
			cv=$(coming_version "$d") && satisfies "$cv" "$op" "$want" || continue
		fi
		if move_along "$h"; then
			judged=
			continue
		fi
		[ "$CHECK" = report ] || continue
		if [ "$kind" = break ]; then
			if plan_version "$d" >/dev/null; then
				say "  $h on this host breaks or conflicts with $cl, which the files of this set would bring"
				BLOCKED=yes
			else
				say "  $h on this host breaks or conflicts with $cl, which is unpacked already"
			fi
			continue
		fi
		if unmet_now "$cl"; then
			say "  $h needs $cl, which the repair cannot give it$past: a set built after the host's updates, or Ubuntu's archive, can"
		else
			say "  $h needs $cl, which unpacking the files of this set would break$past"
			BLOCKED=yes
		fi
	done <"$AFFECTED"
	cat "$ROOTS" "$PLAN" >"$FILES"
	while read -r fp _ xf; do
		for field in Breaks Conflicts; do
			clauses "$xf" "$field"
			while read -r cl; do
				parse_alt "$cl"
				[ -n "$d" ] && ! plan_version "$d" >/dev/null && ! unpacked_at_set "$d" || continue
				hv=$(present_version "$d")
				[ -n "$hv" ] && satisfies "$hv" "$op" "$want" || continue
				! move_along "$d" || continue
				# A conflict of a file of the plan is told apart below, by conflicting.
				[ "$CHECK" = report ] && [ "$field" = Breaks ] || continue
				if plan_version "$fp" >/dev/null; then
					say "  $fp of this set breaks $cl, which this host has"
					BLOCKED=yes
				fi
			done <"$CLAUSES"
		done
	done <"$FILES"
}

# grow_plan closes the plan in both directions until nothing more joins it.
grow_plan() {
	while :; do
		close_plan
		added=
		check_host grow
		[ -n "$added" ] || return 0
	done
}

# find_broken WHICH writes to $BROKEN one "state flag package version" line for every package dpkg
# holds unfinished, of the whole host and not only of the set: apt finishes what it finds, and a
# failure there ends the run half way. `all` counts pending triggers too, which an interrupted run
# leaves; `failed` does not, for after a run that ended well.
find_broken() {
	dpkg-query -W -f='${db:Status-Status} ${db:Status-Eflag} ${Package} ${Version}\n' >"$STATES" 2>/dev/null || die 'the states of the packages cannot be read'
	: >"$BROKEN"
	while read -r s e p v; do
		case $s in
		half-installed | unpacked | half-configured) ;;
		triggers-awaited | triggers-pending) [ "$1" = all ] || [ "$e" = reinstreq ] || continue ;;
		*) [ "$e" = reinstreq ] || continue ;;
		esac
		printf '%s %s %s %s\n' "$s" "$e" "$p" "$v" >>"$BROKEN"
	done <"$STATES"
}

# dpkg_journal: dpkg's journal of status changes is not empty, which is what apt calls "dpkg was
# interrupted". A dry run does not look at it (it takes no lock), so without this look the real run
# would be the first to find it.
dpkg_journal() {
	for f in /var/lib/dpkg/updates/*; do
		case ${f##*/} in *[!0-9]*) ;; *) return 0 ;; esac
	done
	return 1
}

# repair_dpkg prints what brings the packages of $BROKEN back, with no network. It unpacks no more of
# the set than they need: each broken one that a newer file replaces, what those need of the set
# (a broken package often depends on a sibling at exactly the set's version), and what on the host
# needs the version one of them is leaving. Everything else the next run installs with apt, whose dry
# run refuses what would remove or break a package; dpkg makes no such check, so a plan that would
# break a package of the host names no file. --force-confold keeps the host's configuration files, as
# the install does; --auto-deconfigure lets dpkg set aside for a moment what a new version breaks
# until that is upgraded too.
repair_dpkg() {
	new_plan
	: >"$BROKEN_NAMES"
	: >"$MUST"
	held=
	while read -r s e p v; do
		say "  $p $v is $s"
		printf '%s\n' "$p" >>"$BROKEN_NAMES"
		sv=
		if entry=$(set_entry "$p"); then sv=${entry%% *}; fi
		# Its file holds the dependencies that the configuration will ask for, which can be new ones.
		[ -z "$sv" ] || [ "$sv" != "$v" ] || printf '%s %s\n' "$p" "$entry" >>"$ROOTS"
		# A file of the set is unpacked over a package when it replaces its maintainer scripts (a newer
		# version), or when dpkg wants the package installed again (cut while its files were written).
		again=
		case $s in half-installed) again=yes ;; esac
		[ "$e" != reinstreq ] || again=yes
		if [ -n "$sv" ] && { [ -z "$v" ] || dpkg --compare-versions "$sv" gt "$v" || { [ -n "$again" ] && [ "$sv" = "$v" ]; }; }; then
			if [ "$(pkg_want "$p")" = hold ]; then
				held="$held $p"
			else
				plan_add "$p"
				[ -z "$again" ] || printf '%s\n' "$p" >>"$MUST"
			fi
		elif [ -n "$again" ]; then
			say "  this set holds no file that can replace $p: use a set that does, or reinstall it from Ubuntu's archive"
		fi
	done <"$BROKEN"
	if [ -s "$BROKEN" ]; then
		read_host
		grow_plan
		prune_plan
		BLOCKED=
		check_host report
		if other=$(conflicting); then
			say "  a package of this set conflicts with $other on this host, which dpkg could remove"
			BLOCKED=yes
		fi
		if [ -n "$BLOCKED" ]; then
			say 'no command unpacks a file of this set here: use a set that also holds what is named above'
			: >"$PLAN"
		fi
	fi
	unhold=
	fresh=
	while read -r p _ _; do
		[ "$(pkg_want "$p")" != hold ] || unhold="$unhold $p"
		[ -n "$(present_version "$p")" ] || fresh="$fresh $p"
	done <"$PLAN"
	left=
	for p in $held; do
		plan_version "$p" >/dev/null || left="$left $p"
	done
	[ -z "$left" ] || say "held on this host and left out of the repair:$left"
	[ -z "$fresh" ] || say "the repair also installs these, which the set's versions need:$fresh"
	first_of_plan
	rest=
	while read -r p v f; do
		grep -qxF -- "install $f" "$FIRST" || rest="$rest $f"
	done <"$PLAN"
	say 'repair the host with these commands, in this order (they need no network):'
	[ -z "$unhold" ] || fix "apt-mark unhold$unhold"
	while read -r step what; do
		case $step in
		install) fix "dpkg --force-confold --auto-deconfigure --install $what" ;;
		configure) fix "dpkg --force-confold --configure $what" ;;
		esac
	done <"$FIRST"
	[ -z "$rest" ] || fix "dpkg --force-confold --auto-deconfigure --unpack$rest"
	fix 'dpkg --force-confold --configure -a'
}

# resolves FILE...: apt's dry run takes these files and removes nothing.
resolves() {
	# shellcheck disable=SC2086
	try=$(DEBIAN_FRONTEND=noninteractive apt-get -s -y --no-remove --no-install-recommends $APT_OPTS \
		-o Dpkg::Options::=--force-confold install "$@" 2>&1) || return 1
	! printf '%s\n' "$try" | grep -qE '^(Remv|Purg) '
}

# carry NAMES builds the plan that installs those packages of the set with all they need from it, and
# succeeds when apt takes it: first alone, then together with what the run would upgrade, for a new
# version that only fits beside the rest. A package of the plan that is held ends it with status 2.
carry() {
	for with in alone all; do
		new_plan
		if [ "$with" = all ]; then
			while read -r p _ f; do
				! grep -qxF -- "$f" "$TODO" || plan_add "$p"
			done <"$SET"
		fi
		for p in $1; do plan_add "$p"; done
		close_plan
		unhold=
		while read -r p _ _; do
			[ "$(pkg_want "$p")" != hold ] || unhold="$unhold $p"
		done <"$PLAN"
		[ -z "$unhold" ] || return 2
		# shellcheck disable=SC2046
		! resolves $(plan_files) || return 0
	done
	return 1
}

# host_past HAVE OP WANT: the host's version HAVE is past an upper bound of the set.
host_past() {
	case $2 in
	'<<') dpkg --compare-versions "$1" ge "$3" ;;
	'<=' | '=') dpkg --compare-versions "$1" gt "$3" ;;
	*) return 1 ;;
	esac
}

# classify_unmet reads apt's unmet dependencies out of the dry run ($sim) and ends the script with
# the code of what is wrong. It returns when apt named none, and the caller says what is left to say.
classify_unmet() {
	printf '%s\n' "$sim" | sed -n 's/.*Depends: \([a-z0-9][a-z0-9+.-]*\)\(:[a-z0-9]*\)\{0,1\}\( (\([<>=]*\) \([^)]*\))\)\{0,1\}.*/\1 \4 \5/p' >"$STATES"
	[ -s "$STATES" ] || return 0
	held=
	newer=
	missing=
	carried=
	while read -r d op want; do
		# apt writes the strict bounds as "<" and ">", which to dpkg are the obsolete "<=" and ">=".
		case $op in '<') op='<<' ;; '>') op='>>' ;; esac
		hv=$(installed_version "$d")
		need="$d${op:+ ($op $want)}"
		if [ "$(pkg_want "$d")" = hold ]; then
			say "the set needs $need, and $d is held on this host (apt-mark hold)"
			held="$held $d"
		elif [ -n "$hv" ] && [ -n "$want" ] && host_past "$hv" "$op" "$want"; then
			say "this host has $d $hv, newer than the set allows: it needs $need"
			newer=yes
		else
			say "the set needs $need, which this host does not have"
			missing=yes
			if [ -z "$hv" ] && entry=$(set_entry "$d") && { [ -z "$want" ] || dpkg --compare-versions "${entry%% *}" "$op" "$want"; }; then
				carried="$carried $d"
			fi
		fi
	done <"$STATES"
	if [ -n "$held" ]; then
		say 'nothing was changed. To let apt upgrade what is held:'
		fix "apt-mark unhold$held"
		exit "$EXIT_HELD"
	fi
	if [ -n "$newer" ]; then
		say "nothing was changed and the host needs no repair: the set is older than the host there. Use a set built after the host's updates"
		exit "$EXIT_NEWER"
	fi
	[ -n "$missing" ] || return 0
	say 'nothing was changed'
	if [ -z "$carried" ]; then
		say "the set does not hold it: use a set that does, or install it from Ubuntu's archive"
		exit "$EXIT_MISSING"
	fi
	rc=0
	carry "$carried" || rc=$?
	case $rc in
	0)
		# apt, not dpkg: the host is whole, so apt can order what the dry run accepted, and --no-remove
		# keeps it from taking anything away if the host has changed since.
		say 'upgrade os installs no new package. The set holds what is missing; to install it from the set:'
		fix "NEEDRESTART_MODE=l apt-get -y --no-remove --no-install-recommends $APT_OPTS -o Dpkg::Options::=--force-confold install$(plan_files)"
		;;
	2)
		say "what is missing needs a package that is held on this host (apt-mark hold):$unhold"
		say 'to let apt upgrade it:'
		fix "apt-mark unhold$unhold"
		exit "$EXIT_HELD"
		;;
	*)
		say "the set does not hold all that the missing packages need: use a set that does, or install them from Ubuntu's archive"
		;;
	esac
	exit "$EXIT_MISSING"
}

# keep_log writes the whole output of the run of apt to $APT_LOG, readable by root alone, and sets
# KEPT when it did. It prints nothing and is the first step of every failure, so that a terminal that
# is gone cannot lose the reason. /var/log is writable by the group syslog, so the file is made new
# and never written through what is there.
keep_log() {
	KEPT=
	rm -f "$APT_LOG" 2>/dev/null || return 0
	if (
		umask 077
		set -C
		cat "$APT_OUT" "$APT_ERR" >"$APT_LOG"
	) 2>/dev/null; then
		KEPT=yes
	fi
}

# show_apt prints the end of what the maintainer scripts wrote, which is their standard output, and
# says where all of it is. Where it could not be kept, all of it is printed.
show_apt() {
	if [ -n "$KEPT" ]; then
		tail -n 30 "$APT_OUT" >&2 || true
		say "the whole output of apt is in $APT_LOG (readable by root only)"
	else
		cat "$APT_OUT" >&2 || true
	fi
}

# install_failed tells a maintainer script from any other failure of the real run, says what dpkg
# was left holding, and ends the script.
install_failed() {
	keep_log
	say 'apt did not finish: the host is partly upgraded and this set is not installed'
	show_apt
	sed -n 's/.*\(installed\|new\|old\) \([^ ]*\) package \(pre\|post\)-\(installation\|removal\) script .*/\2 \3\4/p' "$APT_ERR" "$APT_OUT" |
		sed -e 's/:[a-z0-9]* / /' -e 's/ preinstallation$/ preinst/' -e 's/ postinstallation$/ postinst/' \
			-e 's/ preremoval$/ prerm/' -e 's/ postremoval$/ postrm/' | sort -u >"$SCRIPTS"
	code=$EXIT_INSTALL
	while read -r p s; do
		code=$EXIT_SCRIPT
		say "the $s script of $p failed; its own messages are above, or further up in the file named there"
		[ ! -e "/var/lib/dpkg/info/$p.$s" ] || say "  the installed script is /var/lib/dpkg/info/$p.$s"
	done <"$SCRIPTS"
	find_broken failed
	if [ -s "$BROKEN" ] || dpkg_journal; then
		repair_dpkg
		say 'if a script fails again, fix what it reports, or use a newer set that replaces the package'
	else
		# A failed prerm is unwound by dpkg: the old version stays installed and whole.
		say 'dpkg holds no package half installed: fix what is reported above first'
	fi
	exit "$code"
}

# The checks of what the bundle holds, before anything on the host changes.
case $MODE in
unbound)
	for o in $OWNED; do
		has_pkg "$o" || die "the bundle holds no $o"
	done
	while read -r p v f; do
		case $p in
		unbound) dpkg --compare-versions "$v" ge "$UNBOUND_FLOOR" || die "unbound $v is under the version floor $UNBOUND_FLOOR" ;;
		dns-root-data)
			# The anchor file of the package itself, read from the copy that is about to be installed.
			dpkg-deb --fsys-tarfile "$f" | tar -xOf - ./usr/share/dns/root.ds 2>/dev/null |
				grep -qE "^\.[[:space:]]+(IN[[:space:]]+)?DS[[:space:]]+$ROOT_TAG[[:space:]]" || die "dns-root-data $v has no trust anchor of tag $ROOT_TAG"
			;;
		esac
	done <"$SET"
	;;
os)
	while read -r p _ _; do
		! is_owned "$p" || die "the bundle holds $p, which only the unbound upgrade and the node bundle change"
	done <"$SET"
	;;
rollback)
	for o in $OWNED; do
		has_pkg "$o" || die "the kept set holds no $o"
	done
	;;
esac

# The packages to hand to apt. A package the host holds at a newer revision than the bundle's (a
# security update its own apt took) is left alone: apt refuses a downgrade, and forcing one would
# undo the update. `os` takes only a package that is installed and older. `rollback` is the one
# exception to all of it: it takes the packages of the kept set that the failed run can have changed
# (every one that differs when it has no record of the run), older or not.
HANDED=
TODO=$(mktemp "${TMPDIR:-/tmp}/ctrlz-todo.XXXXXX")
# TARGETS is the record of the `unbound` run, built beside TODO and moved to --before only when apt
# is about to run.
TARGETS=$(mktemp "${TMPDIR:-/tmp}/ctrlz-targets.XXXXXX")
TMPFILES="$SET $TODO $TARGETS"
[ -z "$BEFORE" ] || TMPFILES="$TMPFILES $BEFORE.new"

# record_target PKG VERSION: one line of the record, for an owned package only.
record_target() {
	is_owned "$1" || return 0
	printf '%s %s\n' "$1" "$2" >>"$TARGETS"
}

# What the real run of apt printed, for show_apt.
APT_OUT=$(mktemp "${TMPDIR:-/tmp}/ctrlz-apt-out.XXXXXX")
APT_ERR=$(mktemp "${TMPDIR:-/tmp}/ctrlz-apt-err.XXXXXX")
TMPFILES="$TMPFILES $APT_OUT $APT_ERR"

# What only `os` keeps: the states of the host's packages, and the work of the printed commands.
if [ "$MODE" = os ]; then
	STATES=$(mktemp "${TMPDIR:-/tmp}/ctrlz-states.XXXXXX")
	BROKEN=$(mktemp "${TMPDIR:-/tmp}/ctrlz-broken.XXXXXX")
	SCRIPTS=$(mktemp "${TMPDIR:-/tmp}/ctrlz-scripts.XXXXXX")
	PLAN=$(mktemp "${TMPDIR:-/tmp}/ctrlz-plan.XXXXXX")
	SCAN=$(mktemp "${TMPDIR:-/tmp}/ctrlz-scan.XXXXXX")
	WORK=$(mktemp "${TMPDIR:-/tmp}/ctrlz-work.XXXXXX")
	FIRST=$(mktemp "${TMPDIR:-/tmp}/ctrlz-first.XXXXXX")
	CLAUSES=$(mktemp "${TMPDIR:-/tmp}/ctrlz-clauses.XXXXXX")
	ALTS=$(mktemp "${TMPDIR:-/tmp}/ctrlz-alts.XXXXXX")
	PROVIDED=$(mktemp "${TMPDIR:-/tmp}/ctrlz-provided.XXXXXX")
	BROKEN_NAMES=$(mktemp "${TMPDIR:-/tmp}/ctrlz-names.XXXXXX")
	ROOTS=$(mktemp "${TMPDIR:-/tmp}/ctrlz-roots.XXXXXX")
	PRESENT=$(mktemp "${TMPDIR:-/tmp}/ctrlz-present.XXXXXX")
	MUST=$(mktemp "${TMPDIR:-/tmp}/ctrlz-must.XXXXXX")
	HOSTDEPS=$(mktemp "${TMPDIR:-/tmp}/ctrlz-hostdeps.XXXXXX")
	NAMES=$(mktemp "${TMPDIR:-/tmp}/ctrlz-moving.XXXXXX")
	AFFECTED=$(mktemp "${TMPDIR:-/tmp}/ctrlz-affected.XXXXXX")
	FILES=$(mktemp "${TMPDIR:-/tmp}/ctrlz-files.XXXXXX")
	TMPFILES="$TMPFILES $STATES $BROKEN $SCRIPTS $PLAN $SCAN $WORK $FIRST $CLAUSES $ALTS $PROVIDED $BROKEN_NAMES $ROOTS $PRESENT"
	TMPFILES="$TMPFILES $MUST $HOSTDEPS $NAMES $AFFECTED $FILES"
fi

wait_dpkg_lock

# A power cut, a killed apt or a failed script of an earlier run is found here, before anything is
# installed. It must be: the loop below takes a package dpkg holds unfinished for one that is not
# installed and leaves it out, so a run over such a host could end in "nothing to install".
if [ "$MODE" = os ]; then
	find_broken all
	if [ -s "$BROKEN" ] || dpkg_journal; then
		say 'dpkg was interrupted before this run (a power cut, a killed run or a failed script); nothing was installed'
		repair_dpkg
		exit "$EXIT_INTERRUPTED"
	fi
fi
HELD=
NEWER=
while read -r p v f; do
	iv=$(installed_version "$p")
	case $MODE in
	rollback)
		is_owned "$p" || continue
		[ "$iv" != "$v" ] || continue
		if [ -n "$BEFORE" ] && [ -f "$BEFORE" ]; then
			# Left alone by the failed run.
			changed_by_run "$p" || continue
			if ! was_handed "$p" "${iv:--}"; then
				# Not at the version the run handed to apt: the host's own version stays, newer or
				# not, unless dpkg holds the package half installed (a failed postinst leaves it
				# unpacked or half-configured, and then it has no installed version to compare).
				case $(pkg_state "$p") in installed | not-installed | config-files | '') continue ;; esac
			fi
		fi
		HANDED="$HANDED $p "
		;;
	os)
		[ -n "$iv" ] || continue
		if ! dpkg --compare-versions "$iv" lt "$v"; then
			[ "$iv" = "$v" ] || dpkg --compare-versions "$iv" eq "$v" || NEWER="$NEWER $p"
			continue
		fi
		[ "$(pkg_want "$p")" != hold ] || HELD="$HELD $p"
		;;
	unbound)
		if [ -n "$iv" ] && dpkg --compare-versions "$iv" ge "$v"; then
			record_target "$p" -
			continue
		fi
		record_target "$p" "$v"
		;;
	esac
	printf '%s\n' "$f" >>"$TODO"
done <"$SET"

# A newer package on the host is not a failure: it is the host's own update, and it stays.
[ -z "$NEWER" ] || printf 'ctrlz-install: this host is newer than the set in these packages, and they stay as they are:%s\n' "$NEWER" || true
# A held package is one: to report success while its update is left out would be false, and apt
# would refuse the whole run at the last moment.
if [ -n "$HELD" ]; then
	say "held on this host (apt-mark hold) while the set has a newer version:$HELD"
	say 'nothing was changed. To let the set upgrade them (hold them again afterwards if you want to):'
	fix "apt-mark unhold$HELD"
	exit "$EXIT_HELD"
fi

if [ ! -s "$TODO" ]; then
	# Nothing to install is not yet a good host: a package repaired by hand, or by an earlier repair
	# above, can be left with a dependency nothing meets, and apt would refuse every later install
	# over it. The set is not recorded as installed on such a host. The check reads no source.
	if [ "$MODE" = os ]; then
		# shellcheck disable=SC2086
		check=$(apt-get check $APT_OPTS -o DPkg::Lock::Timeout=300 2>&1) || {
			printf '%s\n' "$check" | awk '/unmet dependencies/ {u = 1} (u || /^E:/) && n++ < 20 {print "ctrlz-install: apt: " $0}' >&2 || true
			die "apt finds broken dependencies on this host: the set is not recorded as installed. Repair them, with a set that holds the packages or from Ubuntu's archive, then run the upgrade again"
		}
	fi
	printf 'ctrlz-install: nothing to install\n' || true
	if [ "$MODE" = os ] && [ -e /var/run/reboot-required ]; then
		printf 'ctrlz-install: reboot_required\n' || true
	fi
	exit 0
fi
# shellcheck disable=SC2046
set -- $(cat "$TODO")

# Ask apt first, changing nothing (-s): do the packages resolve, and what would it remove? Nothing
# may go. Everything that can fail on the bundle itself (a gap in the closure, a held package)
# fails here, before the host has changed.
ALLOW=
[ "$MODE" != rollback ] || ALLOW='--allow-downgrades'
# shellcheck disable=SC2086
sim=$(DEBIAN_FRONTEND=noninteractive apt-get -s -y --no-install-recommends $ALLOW \
	$APT_OPTS -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 install "$@" 2>&1) || {
	# Without apt's reason the operator cannot tell what is missing.
	printf '%s\n' "$sim" | awk '/unmet dependencies/ {u = 1} (u || /^(E:|Remv |Purg )/) && n++ < 20 {print "ctrlz-install: apt: " $0}' >&2 || true
	[ "$MODE" != os ] || classify_unmet
	die 'the packages of the bundle do not resolve; nothing was changed'
}
# Remv and Purg both: a host that purges still prints what it would take away.
removed=$(printf '%s\n' "$sim" | sed -n -e 's/^Remv \([^ ]*\).*/\1/p' -e 's/^Purg \([^ ]*\).*/\1/p' || true)
[ -z "$removed" ] || die 'the packages of the bundle would remove other packages; nothing was changed'

# The record goes in by a rename, after the dry run: a run that stopped before this point left no
# record, and the caller then knows nothing changed.
if [ "$MODE" = unbound ] && [ -n "$BEFORE" ]; then
	rm -f "$BEFORE"
	cp "$TARGETS" "$BEFORE.new"
	mv -f "$BEFORE.new" "$BEFORE"
fi

[ "$MODE" = os ] || hold_services
# `os` lists the services that need a restart and restarts none (NEEDRESTART_MODE=l): a restart of
# an arbitrary service is the operator's, at a time of their choosing, one node at a time.
APT_SESSION=
# apt_install runs the real install of what the dry run accepted.
apt_install() {
	# shellcheck disable=SC2086
	DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1 $APT_SESSION apt-get -y --no-install-recommends $ALLOW \
		$APT_OPTS -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 \
		install "$@"
}
if [ "$MODE" = os ]; then
	# A dropped SSH session or Ctrl-C must not stop dpkg half way: apt and dpkg leave the terminal's
	# session and the script waits for them. What they print goes to files, so that a terminal that
	# is gone cannot break a write of theirs. The shell takes the signals with a command that does
	# nothing: an ignored signal would be inherited by apt, dpkg and every maintainer script, whose
	# `timeout` and `kill` would then do nothing.
	APT_SESSION='setsid -w'
	trap : HUP INT TERM
	rc=0
	apt_install "$@" >"$APT_OUT" 2>"$APT_ERR" || rc=$?
	trap 'exit 1' HUP INT TERM
	cat "$APT_ERR" >&2 || true
	[ "$rc" = 0 ] || install_failed
else
	# dpkg names the failing package and script on standard error, so it goes into the log too.
	rc=0
	apt_install "$@" >"$APT_OUT" 2>"$APT_ERR" || rc=$?
	cat "$APT_ERR" >&2 || true
	[ "$rc" = 0 ] || {
		keep_log
		show_apt
		die 'the packages of the bundle did not install'
	}
fi
release_services

# What is installed now is what the bundle holds, for the packages that were handed to apt.
while read -r p v f; do
	case $MODE in
	rollback) case $HANDED in *" $p "*) ;; *) continue ;; esac ;;
	os) [ -n "$(installed_version "$p")" ] || continue ;;
	esac
	iv=$(installed_version "$p")
	case $MODE in
	rollback) [ "$iv" = "$v" ] || die "$p is $iv after the rollback, expected $v" ;;
	*) [ -n "$iv" ] && dpkg --compare-versions "$iv" ge "$v" || die "$p is not at the version of the bundle after the install" ;;
	esac
done <"$SET"
if [ "$MODE" = unbound ]; then
	v=$(installed_version unbound)
	dpkg --compare-versions "$v" ge "$UNBOUND_FLOOR" || die "unbound $v is under the version floor $UNBOUND_FLOOR"
fi
# The loop above skips a package that is not installed, and an unfinished one reads as such.
if [ "$MODE" = os ]; then
	find_broken failed
	[ ! -s "$BROKEN" ] || install_failed
fi

printf 'ctrlz-install: %s packages applied\n' "$MODE" || true
if [ "$MODE" = os ] && [ -e /var/run/reboot-required ]; then
	printf 'ctrlz-install: reboot_required\n' || true
fi
