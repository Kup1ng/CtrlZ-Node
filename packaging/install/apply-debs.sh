#!/bin/sh
# apply-debs.sh installs the .deb set of an `unbound` or `os_debs` bundle that ctrlz-verify has
# already verified, and puts a set back (p6-ops 7.3). One caller runs it, and nobody else:
#
#   ctrlz-node upgrade unbound|os    apply-debs.sh unbound|os --stage DIR
#                                    apply-debs.sh rollback   --stage DIR   (the kept set)
#
# `unbound` and `rollback` take one more pair, `--before FILE`. `unbound` writes there, before it
# looks at anything else, the version each owned package had when the run began; `rollback` then
# puts back only the packages that differ from that record, so a run that failed before it changed
# anything (a dry run that does not resolve, a refused floor) puts nothing back, and a package the
# host's own apt had brought to a newer revision is never taken down to the kept set.
#
# DIR is a root-owned copy of the bundle whose every file matched the signed manifest. The script is
# in the bundle, so it is itself under the signature, as apply.sh is for the node bundle.
#
# What it must never do: reach the network (apt's package sources are switched off and curl is not
# used), remove a package, or move a package the kind does not own. It writes nothing but what dpkg
# writes for the packages it installs.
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

# before_version PKG prints the version PKG had when the `unbound` run began, "-" for none.
before_version() {
	while read -r p v; do
		if [ "$p" = "$1" ]; then
			printf '%s' "$v"
			return 0
		fi
	done <"$BEFORE"
	printf '%s' -
}

# The record is written first, by a rename, so a run that died before the host was looked at leaves
# no record, and the caller then knows nothing changed.
if [ "$MODE" = unbound ] && [ -n "$BEFORE" ]; then
	rm -f "$BEFORE" "$BEFORE.new"
	for o in $OWNED; do
		v=$(installed_version "$o")
		printf '%s %s\n' "$o" "${v:--}"
	done >"$BEFORE.new"
	mv -f "$BEFORE.new" "$BEFORE"
fi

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
# exception to all of it: it takes the packages of the kept set that the failed run changed (every
# one that differs when it has no record of the run), older or not.
HANDED=
TODO=$(mktemp "${TMPDIR:-/tmp}/ctrlz-todo.XXXXXX")
TMPFILES="$SET $TODO"
while read -r p v f; do
	iv=$(installed_version "$p")
	case $MODE in
	rollback)
		is_owned "$p" || continue
		[ "$iv" != "$v" ] || continue
		# Unchanged since the failed run began: the host's own version stays, newer or not.
		[ -z "$BEFORE" ] || [ ! -f "$BEFORE" ] || [ "${iv:--}" != "$(before_version "$p")" ] || continue
		HANDED="$HANDED $p "
		;;
	os)
		[ -n "$iv" ] || continue
		dpkg --compare-versions "$iv" lt "$v" || continue
		;;
	unbound)
		if [ -n "$iv" ] && dpkg --compare-versions "$iv" ge "$v"; then
			continue
		fi
		;;
	esac
	printf '%s\n' "$f" >>"$TODO"
done <"$SET"

if [ ! -s "$TODO" ]; then
	printf 'ctrlz-install: nothing to install\n'
	if [ "$MODE" = os ] && [ -e /var/run/reboot-required ]; then
		printf 'ctrlz-install: reboot_required\n'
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
	$APT_OPTS -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 install "$@" 2>/dev/null) || die 'the packages of the bundle do not resolve; nothing was changed'
# Remv and Purg both: a host that purges still prints what it would take away.
removed=$(printf '%s\n' "$sim" | sed -n -e 's/^Remv \([^ ]*\).*/\1/p' -e 's/^Purg \([^ ]*\).*/\1/p' || true)
[ -z "$removed" ] || die 'the packages of the bundle would remove other packages; nothing was changed'

[ "$MODE" = os ] || hold_services
# `os` lists the services that need a restart and restarts none (NEEDRESTART_MODE=l): a restart of
# an arbitrary service is the operator's, at a time of their choosing, one node at a time.
# shellcheck disable=SC2086
DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1 apt-get -y --no-install-recommends $ALLOW \
	$APT_OPTS -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 \
	install "$@" >/dev/null || die 'the packages of the bundle did not install'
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

printf 'ctrlz-install: %s packages applied\n' "$MODE"
if [ "$MODE" = os ] && [ -e /var/run/reboot-required ]; then
	printf 'ctrlz-install: reboot_required\n'
fi
