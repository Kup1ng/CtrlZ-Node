#!/bin/sh
# apply-debs.sh installs the .deb set of an `unbound` or `os_debs` bundle that ctrlz-verify has
# already verified, and puts a set back (p6-ops 7.3). One caller runs it, and nobody else:
#
#   ctrlz-node upgrade unbound|os    apply-debs.sh unbound|os --stage DIR
#   ctrlz-node upgrade os --repair   apply-debs.sh os         --stage DIR --repair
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
# handed to apt, and any of a package's versions then counts. A package of the set that `rollback`
# does not own (the closure) is handed over only when dpkg holds it half written or to be installed
# again at exactly the version of the file: apt accepts nothing until it has that file, and writing
# the same version again moves nothing.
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
#   10  dpkg holds a package unfinished; no package of the set was installed
#   11  a package the set would upgrade is held; no package of the set was installed
#   12  the set needs a package the host does not have; no package of the set was installed
#   13  the host is newer than the set in a package the set depends on; no package of the set was installed
#   14  a maintainer script failed; the set is not installed
#   15  the install did not finish for another reason; the host may be partly upgraded
# A run without --repair on an unfinished host changes nothing. With it, dpkg first finishes what it
# left, and then the run is a normal one in which a file of the set may also replace a package dpkg
# still holds unfinished. What fits the host is apt's judgement alone: no command this script prints
# comes from a dependency rule of its own.
#
# A cut run can leave a broken dependency, or a package that must be installed again. apt refuses such
# a host when it is given files alone, so where the host is meant to be mended one package is named
# beside them (NAMED).
set -eu
umask 022
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
# apt and dpkg translate the lines this script reads ("Depends:", "Remv", a script that failed).
LC_ALL=C.UTF-8
export LC_ALL
unset LANGUAGE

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

# HOLDS: the policy-rc.d in place is this run's, and only then is it this run's to take away.
HOLDS=
hold_services() {
	HOLDS=yes
	if [ -e "$PRC" ] || [ -L "$PRC" ]; then
		if ! grep -qF "$PRC_MARK" "$PRC" 2>/dev/null && [ ! -e "$PRC.ctrlz-saved" ]; then
			mv "$PRC" "$PRC.ctrlz-saved"
		fi
	fi
	printf '#!/bin/sh\n%s\n[ $(( $(date +%%s) - %s )) -lt 3600 ] || exit 0\nexit 101\n' "$PRC_MARK" "$(date +%s)" >"$PRC.new"
	chmod 0755 "$PRC.new"
	mv -f "$PRC.new" "$PRC"
}

# stale_hold: no run can still be relying on what is at $PRC: nothing is there, or a mark of this
# script that has expired. A fresh mark that is not this run's can be that of an `unbound` run whose
# command was killed while its apt goes on, or of another program that runs this script.
stale_hold() {
	[ -f "$PRC" ] || return 0
	since=$(sed -n 's/.*date +%s) - \([0-9][0-9]*\) )).*/\1/p' "$PRC" 2>/dev/null)
	[ -n "$since" ] && [ $(($(date +%s) - since)) -ge 3600 ]
}

release_services() {
	[ -n "$HOLDS" ] || stale_hold || return 0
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
# UNBOUND_LEFT: the owned packages a repair ran dpkg over (see repair_dpkg).
UNBOUND_LEFT=
cleanup() {
	rc=$?
	trap - EXIT
	trap '' HUP INT TERM
	# shellcheck disable=SC2086
	[ -z "$TMPFILES" ] || rm -f $TMPFILES
	release_services || true
	# Said at every end of the run, the good one too: nothing else would ask for that check.
	[ -z "$UNBOUND_LEFT" ] || say "an unfinished Unbound upgrade had left$UNBOUND_LEFT, and this repair ran dpkg over them without checking the resolvers: run sudo ctrlz-node upgrade unbound N (N: the set that was not finished, or a newer one)"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
# A dropped SSH session leaves a pipe with no reader: a write to it then fails instead of killing the
# run. Caught, not ignored, so apt, dpkg and the maintainer scripts get the default again.
trap : PIPE

[ "$(id -u)" = 0 ] || die 'must run as root'
USAGE='usage: apply-debs.sh unbound|os|rollback --stage DIR [--before FILE | --repair]'
[ $# -ge 3 ] && [ $# -le 5 ] || die "$USAGE"
MODE=$1
[ "$2" = --stage ] || die "$USAGE"
STAGE=$3
BEFORE=
REPAIR=
case $# in
4)
	[ "$4" = --repair ] && [ "$MODE" = os ] || die "$USAGE"
	REPAIR=yes
	;;
5)
	[ "$4" = --before ] || die "$USAGE"
	case $5 in /*) ;; *) die 'the before file must be an absolute path' ;; esac
	BEFORE=$5
	;;
esac
case $MODE in unbound | os | rollback) ;; *) die 'unknown mode' ;; esac
# A set of this class is built from one release of Ubuntu. On another, apt would install packages of
# the wrong release, or find every package newer and the set would be recorded as installed.
os_field() {
	grep -m1 "^$1=" /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d "\"'"
}
[ "$MODE" != os ] || { [ "$(os_field ID)" = ubuntu ] && [ "$(os_field VERSION_ID)" = 24.04 ]; } || die 'this host is not Ubuntu 24.04, which the set is built for; nothing was changed'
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
HOSTARCH=$(dpkg --print-architecture) || die 'the architecture of this host cannot be read'
for f in "$STAGE"/debs/*.deb; do
	[ -e "$f" ] || die 'the bundle holds no packages'
	[ -f "$f" ] && [ ! -L "$f" ] || die 'a package of the bundle is not a regular file'
	pkg=$(dpkg-deb --field "$f" Package) && ver=$(dpkg-deb --field "$f" Version) && arch=$(dpkg-deb --field "$f" Architecture) || die 'a package of the bundle cannot be read'
	# apt would report a foreign package as a list of dependencies the host does not have.
	[ "$arch" = all ] || [ "$arch" = "$HOSTARCH" ] || die "the bundle holds $pkg built for $arch, and this host is $HOSTARCH; nothing was changed"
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

# provider NAME OP WANT prints "package version path" of the first file of the set that provides the
# virtual package NAME and meets the need: a need with a version is met only by a Provides with one.
provider() {
	while read -r pp pv pf; do
		provides=$(dpkg-deb --field "$pf" Provides) || die 'a package of the bundle cannot be read'
		[ -n "$provides" ] || continue
		# "a, b (= 1)": one entry a line, so that read splits it into name, relation and version.
		while read -r name _ version; do
			[ "${name%%:*}" = "$1" ] || continue
			version=${version%)}
			[ -z "$3" ] || { [ -n "$version" ] && dpkg --compare-versions "$version" "$2" "$3"; } || continue
			printf '%s %s %s\n' "$pp" "$pv" "$pf"
			return 0
		done <<EOF
$(printf '%s\n' "$provides" | tr ',' '\n')
EOF
	done <"$SET"
	return 1
}

# pkg_want PKG prints dpkg's selection word for PKG (install, hold, deinstall, purge).
pkg_want() {
	dpkg-query -W -f='${db:Status-Want}' "$1" 2>/dev/null || true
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

# unfinished: dpkg holds a package half way (as the last find_broken saw it), or its journal is not
# empty.
unfinished() {
	[ -s "$BROKEN" ] || dpkg_journal
}

# broken_state PKG prints "state flag" of PKG when the last find_broken listed it.
broken_state() {
	while read -r bs be bp _; do
		[ "$bp" != "$1" ] || {
			printf '%s %s\n' "$bs" "$be"
			return 0
		}
	done <"$BROKEN"
	return 1
}

# held_version PKG prints the version dpkg records for PKG, installed or not.
held_version() {
	dpkg-query -W -f='${Version}' "$1" 2>/dev/null || true
}

# must_reinstall PKG VERSION: dpkg holds exactly VERSION half written, or marked to be installed
# again. apt writes the files of the version dpkg records only with --reinstall.
must_reinstall() {
	[ "$(held_version "$1")" = "$2" ] || return 1
	case $(dpkg-query -W -f='${db:Status-Status} ${db:Status-Eflag}' "$1" 2>/dev/null) in half-installed* | *reinstreq) return 0 ;; esac
	return 1
}

# is_removal PKG FLAG: the host was removing PKG when it was cut. One that must be installed again
# first is not taken for that, since dpkg refuses to remove it as it is.
is_removal() {
	[ "$2" != reinstreq ] || return 1
	case $(pkg_want "$1") in deinstall | purge) return 0 ;; esac
	return 1
}

# list_broken names what $BROKEN holds. A removal that was cut is finished, not undone by a file of
# the set, and `dpkg --remove` itself refuses where another package needs the one named. $removing
# is left naming them. The owned packages are never among them: no package depends on Unbound for
# the node's sake, so dpkg would obey and both resolvers would lose their binary. $resolver names
# those, and $others says that something else is unfinished too.
list_broken() {
	removing=
	resolver=
	others=
	while read -r s e p v; do
		say "  $p${v:+ $v} is $s"
		if is_owned "$p"; then
			resolver="$resolver $p"
		elif is_removal "$p" "$e"; then
			removing="$removing $p"
		else
			others=yes
		fi
	done <"$BROKEN"
	[ -z "$removing" ] || {
		say "the host was removing these when it was interrupted:$removing. Finish that first:"
		fix "dpkg --remove$removing"
	}
	[ -z "$resolver" ] || say "on a node,$resolver belong to the Unbound upgrade and must not be removed: finish them with sudo ctrlz-node upgrade unbound N (N: the set that was not finished, or a newer one)"
}

# cannot_finish CODE: the set cannot bring back what dpkg holds unfinished, so no file of it goes in.
cannot_finish() {
	say 'this set cannot finish what dpkg holds unfinished; no package of the set was installed'
	list_broken
	# No set of this class may hold an owned package, so one is not asked for when only those are left.
	[ -n "$removing" ] || { [ -n "$resolver" ] && [ -z "$others" ]; } || say "use a set that also holds what is named, or Ubuntu's archive"
	exit "$1"
}

# apt_says prints, from apt's output on standard input, why it refused: the unmet dependencies, its
# errors and what it would take away.
apt_says() {
	awk '/unmet dependencies/ {u = 1} (u || /^(E:|Remv |Purg )/ || /needs to be reinstalled/) && n++ < 20 {print "ctrlz-install: apt: " $0}' >&2 || true
}

# host_consistent says whether apt finds every dependency of the host met, and prints why not. The
# check reads no source.
host_consistent() {
	# shellcheck disable=SC2086
	check=$(apt-get check $APT_OPTS -o DPkg::Lock::Timeout=300 2>&1) || {
		printf '%s\n' "$check" | apt_says
		return 1
	}
}

# dry_run FILE...: apt's answer about installing these files. It changes nothing.
dry_run() {
	# shellcheck disable=SC2086
	DEBIAN_FRONTEND=noninteractive apt-get -s -y --no-install-recommends $ALLOW $AGAIN \
		$APT_OPTS $PIN_OPTS -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 install $NAMED "$@" 2>&1
}

# removals prints what the dry run in $sim would take away. Remv and Purg both: a host that purges
# still prints what it would take.
removals() {
	printf '%s\n' "$sim" | sed -n -e 's/^Remv \([^ ]*\).*/\1/p' -e 's/^Purg \([^ ]*\).*/\1/p'
}

# host_past HAVE OP WANT: the host's version HAVE is past an upper bound of the set.
host_past() {
	case $2 in
	'<<') dpkg --compare-versions "$1" ge "$3" ;;
	'<=' | '=') dpkg --compare-versions "$1" gt "$3" ;;
	*) return 1 ;;
	esac
}

# unmet_deps writes to $STATES one line for every dependency the dry run in $sim names as unmet:
# "package op version", and for a group of alternatives all of them, joined by "|". apt prints the
# later alternatives on lines of their own, which carry no "Depends:" and follow one that ends in
# " or".
unmet_deps() {
	printf '%s\n' "$sim" | awk '
		{
			line = $0
			if (more) sub(/^[ \t]+/, "", line)
			else if (!sub(/^.*Depends: /, "", line)) next
			more = sub(/ or[ \t]*$/, "", line)
			name = line
			sub(/[^a-z0-9+.-].*$/, "", name)
			bound = substr(line, length(name) + 1)
			sub(/^:[a-z0-9]+/, "", bound)
			if (bound ~ /^ \([<>=]+ [^)]*\)/) { sub(/^ \(/, "", bound); sub(/\).*$/, "", bound) } else bound = ""
			group = group (group == "" ? "" : "|") name (bound == "" ? "" : " " bound)
			if (!more) { print group; group = "" }
		}
		END { if (group != "") print group }' >"$STATES"
}

# classify_unmet FILE...: the dry run of these files did not resolve. When apt names something that is
# held, newer on the host or not there, this ends the script with its code; otherwise it returns.
#
# For a dependency the set holds a file for, the file is added and apt is asked again. So apt, and no
# rule of ours, finds what a command must name: the command of exit 12 is printed only once apt itself
# accepts exactly that list and removes nothing.
classify_unmet() {
	unmet_deps
	[ -s "$STATES" ] || return 0
	extra=
	while :; do
		held=
		newer=
		added=
		lacks=
		# A group of alternatives is one need, which one file that fits closes. Only a need that no
		# file of the set closes is reported as held, newer or missing.
		while read -r group; do
			need= fits= holds= past= met=
			rest=$group
			while [ -n "$rest" ]; do
				one=${rest%%|*}
				case $rest in *'|'*) rest=${rest#*|} ;; *) rest= ;; esac
				d=${one%% *}
				bound=${one#"$d"}
				bound=${bound# }
				op=${bound%% *}
				want=${bound#"$op"}
				want=${want# }
				# apt writes the strict bounds as "<" and ">", which to dpkg are the obsolete "<=" and ">=".
				case $op in '<') op='<<' ;; '>') op='>>' ;; esac
				need="$need${need:+ | }$d${op:+ ($op $want)}"
				hv=$(installed_version "$d")
				if [ "$(pkg_want "$d")" = hold ]; then
					holds="$holds $d"
				elif [ -n "$hv" ] && [ -n "$want" ] && host_past "$hv" "$op" "$want"; then
					past=${past:-"$d $hv"}
				elif [ -n "$hv" ] && { [ -z "$want" ] || dpkg --compare-versions "$hv" "$op" "$want"; }; then
					met=${met:-"$d $hv"}
				elif [ -z "$fits" ] && entry=$(set_entry "$d"); then
					ev=${entry%% *}
					# Only a file that meets the need and is no step back.
					{ [ -n "$want" ] && ! dpkg --compare-versions "$ev" "$op" "$want"; } ||
						{ [ -n "$hv" ] && ! dpkg --compare-versions "$ev" gt "$hv"; } || fits=${entry#* }
				elif [ -z "$fits" ] && entry=$(provider "$d" "$op" "$want"); then
					# A virtual name: the package of the set that provides it is what has to go in.
					pp=${entry%% *}
					entry=${entry#* }
					ev=${entry%% *}
					iv=$(installed_version "$pp")
					if [ "$(pkg_want "$pp")" = hold ]; then
						holds="$holds $pp"
					elif [ -z "$iv" ] || dpkg --compare-versions "$ev" gt "$iv"; then
						fits=${entry#* }
					fi
				fi
			done
			if [ -n "$fits" ]; then
				# One apt already has is not missing: apt's own lines above say why it cannot take it.
				case " $* $extra " in *" $fits "*) continue ;; esac
				say "the set needs $need, which this host does not have"
				extra="$extra $fits"
				added=yes
			elif [ -n "$holds" ]; then
				say "the set needs $need, and$holds is held on this host (apt-mark hold)"
				held="$held$holds"
			elif [ -n "$past" ]; then
				say "this host has $past, newer than the set allows: it needs $need"
				newer=yes
			elif [ -n "$met" ]; then
				# The host meets it: a package of its own needs what the set would change.
				say "a package apt names above needs $need, which this host has ($met) and the set would change"
			else
				say "the set needs $need, which this host does not have"
				lacks=yes
			fi
		done <"$STATES"
		if [ -n "$held" ]; then
			say "$NOTHING. To let apt upgrade what is held:"
			fix "apt-mark unhold$held"
			exit "$EXIT_HELD"
		fi
		if [ -n "$newer" ]; then
			say "$NOTHING and the host needs no repair: the set is older than the host there. Use a set built after the host's updates"
			exit "$EXIT_NEWER"
		fi
		[ -n "$added" ] || break
		# shellcheck disable=SC2086
		if sim=$(dry_run "$@" $extra); then
			if [ -n "$(removals)" ]; then
				# shellcheck disable=SC2046
				say 'installing it from the set would remove:' $(removals)
				say "$NOTHING: use a set that fits this host, or install what is missing from Ubuntu's archive"
				exit "$EXIT_MISSING"
			fi
			say 'upgrade os installs no new package. The set holds what is missing; to install it from the set:'
			# apt, not dpkg: the host is whole (checked above, so the files alone are enough), so apt
			# orders what it has just accepted, and --no-remove keeps it from taking anything away if
			# the host has changed since.
			fix "NEEDRESTART_MODE=l apt-get -y --no-remove --no-install-recommends $APT_OPTS -o Dpkg::Options::=--force-confold install $*$extra"
			exit "$EXIT_MISSING"
		fi
		unmet_deps
	done
	# Nothing is missing: the set does not fit the host for the reason apt gave.
	[ -n "$lacks$extra" ] || return 0
	say "$NOTHING"
	if [ -z "$extra" ]; then
		say "the set does not hold it: use a set that does, or install it from Ubuntu's archive"
	elif [ -n "$lacks" ]; then
		say "the set does not hold all that the missing packages need: use a set that does, or install them from Ubuntu's archive"
	else
		# Nothing more is missing, and the last refusal has a reason of apt's own that the first did not.
		printf '%s\n' "$sim" | apt_says
		say "apt refuses the set with these files too: use a set that fits this host, or install what apt names from Ubuntu's archive"
	fi
	exit "$EXIT_MISSING"
}

# keep_log writes the whole output of dpkg's and apt's runs to $APT_LOG, readable by root alone, and
# sets KEPT when it did. It prints nothing and is the first step of every failure, so that a terminal
# that is gone cannot lose the reason. /var/log is writable by the group syslog, so the file is made
# new and never written through what is there.
keep_log() {
	KEPT=
	rm -f "$APT_LOG" 2>/dev/null || return 0
	if (
		umask 077
		set -C
		cat "$CONF" "$APT_OUT" "$APT_ERR" >"$APT_LOG"
	) 2>/dev/null; then
		KEPT=yes
	fi
}

# show_apt prints the end of what the maintainer scripts wrote, which is their standard output, and
# says where all of it is. Where it could not be kept, all of it is printed.
show_apt() {
	if [ -n "$KEPT" ]; then
		cat "$CONF" "$APT_OUT" | tail -n 30 >&2 || true
		say "the whole output of apt is in $APT_LOG (readable by root only)"
	else
		cat "$CONF" "$APT_OUT" >&2 || true
	fi
}

# unattended CMD...: a run of dpkg or apt that a dropped SSH session or Ctrl-C must not stop half way.
# apt and dpkg leave the terminal's session (APT_SESSION) and the script waits for them; the caller
# sends their output to files, so that a terminal that is gone cannot break a write of theirs. The
# shell takes the signals with a command that does nothing: an ignored signal would be inherited by
# apt, dpkg and every maintainer script, whose `timeout` and `kill` would then do nothing. The result
# is in rc.
unattended() {
	trap : HUP INT TERM
	rc=0
	"$@" || rc=$?
	trap 'exit 1' HUP INT TERM
}

# failed_scripts FILE...: one "package script" line in $SCRIPTS for every maintainer script that dpkg
# says failed.
failed_scripts() {
	sed -n 's/.*\(installed\|new\|old\) \([^ ]*\) package \(pre\|post\)-\(installation\|removal\) script .*/\2 \3\4/p' "$@" |
		sed -e 's/:[a-z0-9]* / /' -e 's/ preinstallation$/ preinst/' -e 's/ postinstallation$/ postinst/' \
			-e 's/ preremoval$/ prerm/' -e 's/ postremoval$/ postrm/' | sort -u >"$SCRIPTS"
}

# report_scripts names them, and sets CODE to 14 when there is one.
report_scripts() {
	while read -r p s; do
		CODE=$EXIT_SCRIPT
		say "the $s script of $p failed; its own messages are above, or further up in the file named there"
		[ ! -e "/var/lib/dpkg/info/$p.$s" ] || say "  the installed script is /var/lib/dpkg/info/$p.$s"
	done <"$SCRIPTS"
}

# install_failed tells a maintainer script from any other failure of the real run, says what dpkg
# was left holding, and ends the script.
install_failed() {
	keep_log
	say 'apt did not finish: the host is partly upgraded and this set is not installed'
	show_apt
	CODE=$EXIT_INSTALL
	failed_scripts "$APT_ERR" "$APT_OUT"
	report_scripts
	find_broken failed
	if unfinished; then
		list_broken
		say 'run this upgrade again with --repair; if a script fails again, fix what it reports, or use a newer set that replaces the package'
	else
		# A failed prerm is unwound by dpkg: the old version stays installed and whole.
		say 'dpkg holds no package half installed: fix what is reported above first'
	fi
	exit "$CODE"
}

# repair_dpkg is what --repair does before the run goes on as a normal one: dpkg finishes what it
# left, which also writes its journal into the database (apt's real run stops on a journal). It may
# fail. What it leaves is apt's to replace with a newer file of the set; but where a script failed and
# the set holds no newer version of its package, nothing is installed on top.
repair_dpkg() {
	say 'repair: finishing what dpkg left (dpkg --configure -a)'
	REPAIRED=yes
	NOTHING='no package of the set was installed'
	CONF=$CONF_FILE
	# An owned package here was left by a cut `upgrade unbound`. This run has no check of a resolver,
	# so it says at its end that one is due (cleanup), and holds the services as `unbound` does.
	while read -r _ e p _; do
		! is_owned "$p" || is_removal "$p" "$e" || UNBOUND_LEFT="$UNBOUND_LEFT $p"
	done <"$BROKEN"
	[ -z "$UNBOUND_LEFT" ] || hold_services
	# shellcheck disable=SC2086
	unattended env DEBIAN_FRONTEND=noninteractive $APT_SESSION dpkg --force-confold --configure -a >"$CONF" 2>&1
	configured=$rc
	release_services
	[ "$configured" = 0 ] || keep_log
	wait_dpkg_lock
	find_broken all
	[ "$configured" != 0 ] || return 0
	failed_scripts "$CONF"
	stuck=
	while read -r p s; do
		broken_state "$p" >/dev/null || continue
		entry=$(set_entry "$p") && dpkg --compare-versions "${entry%% *}" gt "$(held_version "$p")" || stuck="$stuck $p"
	done <"$SCRIPTS"
	[ -n "$stuck" ] || return 0
	CODE=$EXIT_SCRIPT
	report_scripts
	show_apt
	say "this set holds no newer version of$stuck: fix what the script reports, or use a set that does; no package of the set was installed"
	exit "$CODE"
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

# What the real run of apt printed, for show_apt. CONF is what `dpkg --configure -a` of a repair
# printed; without one it reads as nothing.
APT_OUT=$(mktemp "${TMPDIR:-/tmp}/ctrlz-apt-out.XXXXXX")
APT_ERR=$(mktemp "${TMPDIR:-/tmp}/ctrlz-apt-err.XXXXXX")
TMPFILES="$TMPFILES $APT_OUT $APT_ERR"
CONF=/dev/null
# PINS, for `rollback` alone: apt keeps a package that must be installed again only when some file it
# knows holds the version dpkg records or the one apt's policy prefers, and says it "can't find an
# archive" otherwise (pkgApplyStatus). The kept set can be older than what is there, and an older
# version is preferred only with a pin of 1000 or more. The host's own pins are not read for this call.
PINS=
PIN_OPTS=
if [ "$MODE" = rollback ]; then
	PINS=$(mktemp "${TMPDIR:-/tmp}/ctrlz-pins.XXXXXX")
	TMPFILES="$TMPFILES $PINS"
	PIN_OPTS="-o Dir::Etc::Preferences=$PINS -o Dir::Etc::PreferencesParts=/dev/null"
fi
# What only `os` keeps: the states of the host's packages and the failed scripts.
if [ "$MODE" = os ]; then
	STATES=$(mktemp "${TMPDIR:-/tmp}/ctrlz-states.XXXXXX")
	BROKEN=$(mktemp "${TMPDIR:-/tmp}/ctrlz-broken.XXXXXX")
	SCRIPTS=$(mktemp "${TMPDIR:-/tmp}/ctrlz-scripts.XXXXXX")
	CONF_FILE=$(mktemp "${TMPDIR:-/tmp}/ctrlz-conf.XXXXXX")
	TMPFILES="$TMPFILES $STATES $BROKEN $SCRIPTS $CONF_FILE"
fi

wait_dpkg_lock

# The way back must work after a cut: apt's real run stops on the journal of a dpkg that was killed,
# so dpkg finishes first. What it cannot finish is for apt to replace below.
if [ "$MODE" = rollback ] && dpkg_journal; then
	say 'dpkg was interrupted: finishing what it left before the put-back (dpkg --configure -a)'
	hold_services
	DEBIAN_FRONTEND=noninteractive dpkg --force-confold --configure -a >"$APT_OUT" 2>&1 || say 'dpkg --configure -a failed; apt is asked all the same'
	cat "$APT_OUT" >&2 || true
	wait_dpkg_lock
fi

# ALLOW and AGAIN are what the kind adds to apt's options; APT_SESSION takes apt out of the
# terminal's session (see unattended).
ALLOW=
[ "$MODE" != rollback ] || ALLOW='--allow-downgrades'
AGAIN=
APT_SESSION=
# REPAIRED: dpkg has been made to finish what it was doing, so the host may have changed.
REPAIRED=
NOTHING='nothing was changed'

# A power cut, a killed apt or a failed script of an earlier run is found here, before anything is
# installed. It must be: the loop below takes a package dpkg holds unfinished for one that is not
# installed and leaves it out, so a run over such a host could end in "nothing to install". Running
# maintainer scripts again is the operator's decision, so without --repair nothing changes.
if [ "$MODE" = os ]; then
	find_broken all
	if unfinished; then
		if [ -z "$REPAIR" ]; then
			say 'dpkg was interrupted before this run (a power cut, a killed run or a failed script); nothing was installed'
			list_broken
			say 'run this upgrade again with --repair'
			exit "$EXIT_INTERRUPTED"
		fi
		APT_SESSION='setsid -w'
		repair_dpkg
		# `dpkg --configure -a` leaves a package that is selected for removal where it is.
		while read -r _ e p _; do
			! is_removal "$p" "$e" || cannot_finish "$EXIT_INTERRUPTED"
		done <"$BROKEN"
	fi
fi

# Asked before the host is judged, not after: apt-get check takes the package lock and can wait 300 s
# for it, and whatever another apt did meanwhile must be what the loop below reads.
UNMET=
if [ "$MODE" != os ] || [ -n "$REPAIR" ]; then
	host_consistent 2>/dev/null || UNMET=yes
fi

HELD=
NEWER=
# FIRST is "package=version" of the first file that goes to apt.
FIRST=
while read -r p v f; do
	iv=$(installed_version "$p")
	case $MODE in
	rollback)
		if ! is_owned "$p"; then
			# The closure moves no version. But one the cut run left to be installed again is a
			# package apt must be given the file of, or it refuses the whole call.
			case $(dpkg-query -W -f='${db:Status-Eflag}' "$p" 2>/dev/null) in reinstreq) ;; *) continue ;; esac
			[ "$(held_version "$p")" = "$v" ] || continue
		else
			[ "$iv" != "$v" ] || continue
			if [ -n "$BEFORE" ] && [ -f "$BEFORE" ]; then
				# Left alone by the failed run.
				changed_by_run "$p" || continue
				if ! was_handed "$p" "${iv:--}"; then
					# Not at the version the run handed to apt: the host's own version stays, newer
					# or not, unless dpkg holds the package half installed (a failed postinst leaves
					# it unpacked or half-configured, and then it has no installed version to compare).
					case $(pkg_state "$p") in installed | not-installed | config-files | '') continue ;; esac
				fi
			fi
		fi
		HANDED="$HANDED $p "
		! must_reinstall "$p" "$v" || AGAIN=--reinstall
		printf 'Package: %s\nPin: version %s\nPin-Priority: 1001\n\n' "$p" "$v" >>"$PINS"
		;;
	os)
		if [ -n "$REPAIRED" ] && state=$(broken_state "$p"); then
			# A file of the set replaces a package dpkg holds unfinished when it is newer, and one cut
			# while its files were written also at the same version. Never an older one.
			iv=$(held_version "$p")
			if [ -n "$iv" ] && ! dpkg --compare-versions "$iv" lt "$v"; then
				if dpkg --compare-versions "$iv" gt "$v"; then
					NEWER="$NEWER $p"
					continue
				fi
				case $state in half-installed* | *reinstreq) AGAIN=--reinstall ;; *) continue ;; esac
			fi
		else
			[ -n "$iv" ] || continue
			if ! dpkg --compare-versions "$iv" lt "$v"; then
				[ "$iv" = "$v" ] || dpkg --compare-versions "$iv" eq "$v" || NEWER="$NEWER $p"
				continue
			fi
		fi
		[ "$(pkg_want "$p")" != hold ] || HELD="$HELD $p"
		;;
	unbound)
		if [ -n "$iv" ] && dpkg --compare-versions "$iv" ge "$v"; then
			record_target "$p" -
			continue
		fi
		record_target "$p" "$v"
		! must_reinstall "$p" "$v" || AGAIN=--reinstall
		;;
	esac
	printf '%s\n' "$f" >>"$TODO"
	FIRST=${FIRST:-"$p=$v"}
done <"$SET"

# handed_states: what dpkg holds of each package `rollback` hands to apt, as it was judged.
handed_states() {
	for hp in $HANDED; do
		dpkg-query -W -f='${Package} ${db:Status-Status} ${db:Status-Eflag} ${Version}\n' "$hp" 2>/dev/null || true
	done
}
JUDGED=$(handed_states)

# left_to_reinstall names the packages that must be installed again and were not handed to apt.
left_to_reinstall() {
	dpkg-query -W -f='${db:Status-Eflag} ${Package}\n' 2>/dev/null | while read -r le lp; do
		[ "$le" = reinstreq ] || continue
		case $HANDED in *" $lp "*) ;; *) printf ' %s' "$lp" ;; esac
	done
}

# forward_way: the put-back moves no version of the closure, so what it cannot write again from the
# kept set, or cannot fit to it, is mended only by going forward: the next `unbound` run hands apt
# the whole newer set.
forward_way() {
	left=$(left_to_reinstall)
	[ -z "$left" ] || say "the kept set cannot write these again:$left"
	say 'the put-back could not mend the host. Going forward may: finish dpkg with the command below, then run sudo ctrlz-node upgrade unbound N (N: the set that was not finished, or a newer one)'
	fix 'dpkg --configure -a'
}

# A newer package on the host is not a failure: it is the host's own update, and it stays.
[ -z "$NEWER" ] || printf 'ctrlz-install: this host is newer than the set in these packages, and they stay as they are:%s\n' "$NEWER" || true
# A held package is one: to report success while its update is left out would be false, and apt
# would refuse the whole run at the last moment.
if [ -n "$HELD" ]; then
	say "held on this host (apt-mark hold) while the set has a version to install:$HELD"
	say "$NOTHING. To let the set upgrade them (hold them again afterwards if you want to):"
	fix "apt-mark unhold$HELD"
	exit "$EXIT_HELD"
fi

if [ ! -s "$TODO" ]; then
	# Nothing to install is not yet a good host: a package repaired by hand, or by the repair above,
	# can be left unfinished or with a dependency nothing meets, and apt would refuse every later
	# install over it. The set is not recorded as installed on such a host.
	if [ "$MODE" = os ]; then
		if [ -n "$REPAIRED" ] && unfinished; then
			keep_log
			show_apt
			cannot_finish "$EXIT_INSTALL"
		fi
		host_consistent || die "apt finds broken dependencies on this host: the set is not recorded as installed. Repair them, with a set that holds the packages or from Ubuntu's archive, then run the upgrade again"
	fi
	[ "$MODE" != rollback ] || [ -z "$(left_to_reinstall)" ] || forward_way
	printf 'ctrlz-install: nothing to install\n' || true
	if [ "$MODE" = os ] && [ -e /var/run/reboot-required ]; then
		printf 'ctrlz-install: reboot_required\n' || true
	fi
	exit 0
fi
# shellcheck disable=SC2046
set -- $(cat "$TODO")

# Ask apt first: do the packages resolve, and what would it remove? Nothing may go. Everything that
# can fail on the bundle itself (a gap in the closure, a held package) fails here, before apt has
# changed the host.
# The dry run does not see the journal of a killed dpkg, and the real run stops on it: the record
# would then name versions as handed to an apt that never ran, and the put-back would stop as well.
if [ "$MODE" = unbound ] && dpkg_journal; then
	say "dpkg was interrupted before this run (a power cut or a killed run); $NOTHING. Finish that, then run the upgrade again:"
	fix 'dpkg --configure -a'
	exit 1
fi
# apt takes the files out of its command line before it looks at the host (DoInstall), so files alone
# read as "no packages given": on a host with a broken dependency apt then refuses before it has looked
# at the files that would mend it. With a package named beside them it goes on, and accepts only when
# the files mend all of it. The name is the first file's own package at its version, so it asks for
# nothing more. A whole host gets the files alone, and `os` without --repair mends nothing.
NAMED=
[ -z "$UNMET" ] || NAMED=$FIRST
sim=$(dry_run "$@") || {
	# Without apt's reason the operator cannot tell what is missing.
	printf '%s\n' "$sim" | apt_says
	if [ "$MODE" = os ]; then
		if [ -n "$REPAIRED" ] && unfinished; then
			cannot_finish "$EXIT_INTERRUPTED"
		fi
		# A dependency the host had broken before is named among the unmet ones, and is not the set's.
		host_consistent || die "this host had broken dependencies before this run, and this set does not repair them; $NOTHING"
		classify_unmet "$@"
	fi
	[ "$MODE" != rollback ] || forward_way
	die "the packages of the bundle do not resolve; $NOTHING"
}
removed=$(removals)
if [ -n "$removed" ]; then
	# shellcheck disable=SC2086
	say 'apt would remove:' $removed
	[ -z "$REPAIRED" ] || ! unfinished || cannot_finish "$EXIT_INTERRUPTED"
	# A broken pair of the closure can make apt answer with a removal instead of an error.
	[ "$MODE" != rollback ] || forward_way
	die "the packages of the bundle would remove other packages; $NOTHING"
fi

# The record goes in by a rename, after the dry run: a run that stopped before this point left no
# record, and the caller then knows nothing changed.
if [ "$MODE" = unbound ] && [ -n "$BEFORE" ]; then
	rm -f "$BEFORE"
	cp "$TARGETS" "$BEFORE.new"
	# A later run reads this record after a power cut inside apt: an empty one would forget what was
	# handed over. It is on disk, content first, before apt is asked. A record that is not is removed,
	# since its name alone tells the caller that apt may have run.
	sync "$BEFORE.new" || die "the record of the run could not be written to disk; $NOTHING"
	mv -f "$BEFORE.new" "$BEFORE"
	sync "${BEFORE%/*}" || {
		rm -f "$BEFORE"
		die "the record of the run could not be written to disk; $NOTHING"
	}
fi

# The dry run takes no lock and the real run may wait for one: an apt run by hand can have moved a
# package since it was judged, and the pins and --allow-downgrades would take that back.
if [ "$MODE" = rollback ]; then
	wait_dpkg_lock
	[ "$(handed_states)" = "$JUDGED" ] || die 'another apt or dpkg run changed the host while the put-back was prepared: nothing was put back'
fi

[ "$MODE" = os ] || hold_services
# `os` lists the services that need a restart and restarts none (NEEDRESTART_MODE=l): a restart of
# an arbitrary service is the operator's, at a time of their choosing, one node at a time. A
# package's own maintainer script may still restart its own service.
# apt_install runs the real install of what the dry run accepted.
apt_install() {
	# shellcheck disable=SC2086
	DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1 $APT_SESSION apt-get -y --no-remove --no-install-recommends $ALLOW $AGAIN \
		$APT_OPTS $PIN_OPTS -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 \
		install $NAMED "$@"
}
if [ "$MODE" = os ]; then
	APT_SESSION='setsid -w'
	unattended apt_install "$@" >"$APT_OUT" 2>"$APT_ERR"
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
		[ "$MODE" != rollback ] || forward_way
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
	rollback)
		[ "$iv" = "$v" ] || {
			forward_way
			die "$p is $iv after the rollback, expected $v"
		}
		;;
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
