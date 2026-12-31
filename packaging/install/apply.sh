#!/bin/sh
# apply.sh installs a node bundle that ctrlz-verify has already verified
# (p4-nodes 4.2 step 2, 7.1). Two callers run it, and nobody else:
#
#   node.sh                  apply.sh install --stage DIR --version N ...   (first install)
#   ctrlz-node upgrade       apply.sh upgrade --stage DIR --version N       (root one-shot)
#
# and one more, for going back (p7-admin-ops 10.3), run by the root upgrade unit and by
# `ctrlz-node rollback` from the kept copy of the build that is being left:
#
#   apply.sh rollback --stage DIR --version N --leaving M
#
# DIR is the kept copy of version N, the one that ran before M. It installs the binaries, the units and
# the files of that copy and nothing else of it: no package, no account, never root.json or the keys,
# and never the floor. It writes node.running alone and removes the kept copy of M.
#
# Both hand it a root-owned staging directory whose every file matched the signed
# manifest. The script is in the bundle, so it is itself under the signature, and
# it is the one place the install steps live: an upgrade is an install that keeps
# the host's identity and configuration.
#
# What it must never do: reach the network (apt's package sources are switched
# off and curl is not used), run anything it did not get from the staging
# directory, or let the agent account install anything. It writes only where the
# lists next to it (accounts.conf, dirs.conf, files.conf) say.
set -eu
umask 022
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
# apt and dpkg translate the lines this script reads ("Remv", "Depends:").
LC_ALL=C.UTF-8
export LC_ALL
unset LANGUAGE

# The oldest Ubuntu 24.04 unbound revision that carries the DNSBomb fix; the agent
# applies the same floor when it starts Unbound (p4-nodes 7.3). A newer revision or
# a newer upstream passes. P6 re-confirms the pin against later advisories.
UNBOUND_FLOOR='1.19.2-1ubuntu3.1'

# The soft memory limit of the DNS process's collector, as a share of the host's memory. It
# must stay below the MemoryMax of ctrlz-dns.service (75%), which is the hard stop: between the
# two the collector works harder, and the room also holds what it does not count (socket
# buffers, mapped tables). internal/pkgcheck holds the two numbers apart.
DNS_GOMEMLIMIT_PERCENT=60

die() {
	printf 'ctrlz-install: %s\n' "$*" >&2
	exit 1
}

# The services that were running when the script began, and the policy-rc.d it put in
# place. cleanup runs on every exit: it takes the policy-rc.d away, and when the
# script failed it starts again each service it had stopped. Without that a failed
# upgrade (a full disk, a failed sysctl, a refused profile reload) would leave a
# node that served DNS with no DNS and no agent until someone noticed, because the
# units were stopped by hand and systemd's Restart= does not undo that.
WAS_ACTIVE=
# The units of the node that run its own binary. The slots come first so that they stop
# before the proxy that sends to them.
NODE_UNITS="ctrlz-xray@a.service ctrlz-xray@b.service ctrlz-xrayctl.service ctrlz-block.service ctrlz-agent.service ctrlz-dns.service ctrlz-proxy.service"
# The ones that are enabled: the slots are not, the agent starts the active one.
ENABLED_UNITS="ctrlz-agent.service ctrlz-dns.service ctrlz-proxy.service ctrlz-block.service ctrlz-xrayctl.service"
PRC=/usr/sbin/policy-rc.d
PRC_MARK='# ctrlz-install: no service starts while the packages install'

release_services() {
	if [ -f "$PRC" ] && grep -qF "$PRC_MARK" "$PRC" 2>/dev/null; then
		rm -f "$PRC"
	fi
	if [ ! -e "$PRC" ] && [ -e "$PRC.ctrlz-saved" ]; then
		mv "$PRC.ctrlz-saved" "$PRC"
	fi
	return 0
}

# apt never reads a package source: only the bundle's own .deb files are installed
# (T-359). With no source list apt has no index to download from, so no --no-download
# is needed; real apt refuses that flag together with local .deb files.
#
# Purge and AutomaticRemove are pinned off: an administrator's apt.conf.d may set
# APT::Get::Purge, and then the dry run prints "Purg <pkg>" and not "Remv <pkg>", so the
# check of what would be removed (apply_packages) saw nothing while the real run purged
# the package and its configuration (p4n-W5c-r6-4). AutomaticRemove would take packages
# the bundle never named.
APT_OPTS="-o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=/dev/null -o APT::Get::Purge=false -o APT::Get::AutomaticRemove=false"

# What apply_packages changed before apt ran, so a failed apt can put it back: the
# host's own chrony.conf and the masks on the distribution's Unbound units. PRE_APT is 1
# from the first of those changes until apt has succeeded. The time daemon needs no
# such care: systemd-timesyncd goes out in the same apt transaction that brings chrony
# in, so a transaction that fails leaves it installed (p4n-W5c-r5-2, r5-8).
PRE_APT=0
CHRONY_PREV=
CHRONY_ORIG_NEW=0
CHRONY_WAS_HERE=
UNBOUND_WAS_HERE=
MASKED_BY_US=

# pkg_here PKG: dpkg holds files of the package (installed, unpacked or half-configured),
# as opposed to never seen, removed or only its configuration kept.
pkg_here() {
	case $(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null) in '' | not-installed | config-files) return 1 ;; esac
	return 0
}

revert_pre_apt() {
	[ "$PRE_APT" = 1 ] || return 0
	PRE_APT=0
	# A failed dpkg transaction can leave a package configured: its postinst ran, and
	# for unbound that enabled unbound.service, which only the mask keeps off. So what
	# apt brought in is judged by the package state now, not by the exit code: a package
	# this run added keeps the node's chrony.conf and the masks, and only a host where
	# apt changed nothing gets its own file and units back (p4n-W5c-r6-5).
	if pkg_here chrony && [ -z "$CHRONY_WAS_HERE" ]; then
		:
	elif [ "$CHRONY_PREV" = none ]; then
		rm -f /etc/chrony/chrony.conf
	elif [ -n "$CHRONY_PREV" ] && [ -f "$CHRONY_PREV" ]; then
		mv -f "$CHRONY_PREV" /etc/chrony/chrony.conf
		[ "$CHRONY_ORIG_NEW" = 0 ] || rm -f /etc/chrony/chrony.conf.ctrlz-orig
	fi
	if pkg_here unbound && [ -z "$UNBOUND_WAS_HERE" ]; then
		return 0
	fi
	for u in $MASKED_BY_US; do
		systemctl unmask "$u" >/dev/null 2>&1 || true
	done
	return 0
}

cleanup() {
	rc=$?
	trap - EXIT
	# A second signal (Ctrl-C and the forwarded TERM of ctrlz-node upgrade arrive together)
	# must not cut this short: it is what starts the stopped units again.
	trap '' HUP INT TERM
	release_services || true
	[ "$rc" -eq 0 ] || revert_pre_apt || true
	if [ "$rc" -ne 0 ]; then
		for u in $WAS_ACTIVE; do
			systemctl is-active --quiet "$u" >/dev/null 2>&1 || systemctl start "$u" >/dev/null 2>&1 || true
		done
	fi
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

[ "$(id -u)" = 0 ] || die 'must run as root'
[ $# -ge 1 ] || die 'usage: apply.sh install|upgrade --stage DIR --version N [options]'
MODE=$1
shift
case $MODE in install | upgrade | rollback) ;; *) die "unknown mode" ;; esac

STAGE=
VERSION=
HUB=
PIN=
ROOT_JSON=
NODE_CA=
TOKEN_FILE=
DNS_BIND=
DNS_ADV=
PROXY_BIND=
PROXY_ADV=
FREE_BIND=
FREE_ADV=
FREE_OUT=
PANEL_ADDRS=
LEAVING=

while [ $# -gt 0 ]; do
	[ $# -ge 2 ] || die "option $1 needs a value"
	case $1 in
	--stage) STAGE=$2 ;;
	--version) VERSION=$2 ;;
	--hub) HUB=$2 ;;
	--pin) PIN=$2 ;;
	--root-json) ROOT_JSON=$2 ;;
	--node-ca) NODE_CA=$2 ;;
	--enroll-token-file) TOKEN_FILE=$2 ;;
	--dns-bind-ip) DNS_BIND=$2 ;;
	--dns-advertised-ip) DNS_ADV=$2 ;;
	--proxy-bind-ip) PROXY_BIND=$2 ;;
	--proxy-advertised-ip) PROXY_ADV=$2 ;;
	--free-bind-ip) FREE_BIND=$2 ;;
	--free-advertised-ip) FREE_ADV=$2 ;;
	--free-outgoing-ip) FREE_OUT=$2 ;;
	--panel-addrs) PANEL_ADDRS=$2 ;;
	--leaving) LEAVING=$2 ;;
	*) die "unknown option" ;;
	esac
	shift 2
done

[ -d "$STAGE" ] || die 'no staging directory'
# apt installs a local file only by an absolute path.
case $STAGE in /*) ;; *) die 'the staging directory must be an absolute path' ;; esac
case $VERSION in '' | *[!0-9]*) die 'bad version' ;; esac
if [ "$MODE" = rollback ]; then
	case $LEAVING in '' | *[!0-9]*) die 'a rollback needs --leaving, the version it leaves' ;; esac
	[ "$LEAVING" != "$VERSION" ] || die 'a rollback leaves another version than the one it installs'
	[ -z "$HUB$PIN$ROOT_JSON$NODE_CA$TOKEN_FILE$DNS_BIND$PROXY_BIND$FREE_BIND$PANEL_ADDRS" ] || die 'a rollback takes no identity or address'
elif [ -n "$LEAVING" ]; then
	die '--leaving is for a rollback'
fi
for f in accounts.conf dirs.conf files.conf; do
	[ -f "$STAGE/packaging/$f" ] || die "the bundle has no packaging/$f"
done

# is_ip: an address by its characters only. agent.conf is parsed strictly by the
# agent, but a value with a newline or a space must never reach it from here.
is_ip() {
	case $1 in '' | *[!0-9a-fA-F:.]*) return 1 ;; esac
	case $1 in *.* | *:*) return 0 ;; esac
	return 1
}

# check_addrs VERIFIER: the addresses by what the agent will accept (ctrlz-verify addr),
# not by characters: "10.0.0.256", "1.2.3" and "0.0.0.0" pass is_ip, and an install that
# wrote them would report success for a node whose agent then refuses its own
# agent.conf on every start (p4n-W5c-r6-3). agent.conf splits panel_addrs on commas, so
# an empty element is refused here too, where the shell would drop it.
check_addrs() {
	case $PANEL_ADDRS in , | ,* | *, | *,,*) die 'bad --panel-addrs' ;; esac
	_v=$1
	shift
	set -- "$DNS_BIND" "$DNS_ADV" "$PROXY_BIND" "$PROXY_ADV"
	[ -z "$FREE_BIND" ] || set -- "$@" "$FREE_BIND" "$FREE_ADV"
	[ -z "$FREE_OUT" ] || set -- "$@" "$FREE_OUT"
	if [ -n "$PANEL_ADDRS" ]; then
		_ifs=$IFS
		IFS=,
		# The characters were checked above: no glob and no space can be in the value.
		# shellcheck disable=SC2086
		set -- "$@" $PANEL_ADDRS
		IFS=$_ifs
	fi
	"$_v" addr "$@" || die 'an address is not one the node can run with (--dns-bind-ip, --dns-advertised-ip, --proxy-bind-ip, --proxy-advertised-ip, --free-bind-ip, --free-advertised-ip, --free-outgoing-ip, --panel-addrs)'
}

if [ "$MODE" = install ]; then
	[ -n "$HUB" ] && [ -n "$PIN" ] && [ -f "$ROOT_JSON" ] && [ -f "$NODE_CA" ] || die 'install needs --hub, --pin, --root-json and --node-ca'
	# In a bracket expression the "]" comes first and the "[" and "-" are literal.
	case $HUB in *[!]0-9A-Za-z.:[-]*) die 'bad hub' ;; esac
	case $PIN in sha256//*) ;; *) die 'bad pin' ;; esac
	case ${PIN#sha256//} in '' | *[!A-Za-z0-9+/=]*) die 'bad pin' ;; esac
	[ -z "$DNS_ADV" ] && DNS_ADV=$DNS_BIND
	[ -z "$PROXY_ADV" ] && PROXY_ADV=$PROXY_BIND
	for a in "$DNS_BIND" "$DNS_ADV" "$PROXY_BIND" "$PROXY_ADV"; do
		is_ip "$a" || die 'the four addresses must be IP addresses'
	done
	# D82: the third address is both or neither, and no other role's address (see node.sh).
	if [ -n "$FREE_BIND" ] || [ -n "$FREE_ADV" ]; then
		[ -n "$FREE_BIND" ] && [ -n "$FREE_ADV" ] || die '--free-bind-ip and --free-advertised-ip are given together or not at all'
		is_ip "$FREE_BIND" && is_ip "$FREE_ADV" || die 'the free addresses must be IP addresses'
		[ "$FREE_BIND" != "$DNS_BIND" ] && [ "$FREE_BIND" != "$PROXY_BIND" ] && [ "$FREE_ADV" != "$DNS_ADV" ] && [ "$FREE_ADV" != "$PROXY_ADV" ] || die 'a free address equals a dns or proxy address'
		[ "$FREE_OUT" != "$FREE_BIND" ] && [ "$FREE_OUT" != "$FREE_ADV" ] || die '--free-outgoing-ip is a free address'
	fi
	[ -z "$FREE_OUT" ] || is_ip "$FREE_OUT" || die 'bad --free-outgoing-ip'
	case $PANEL_ADDRS in *[!0-9a-fA-F:.,]*) die 'bad --panel-addrs' ;; esac
	# The staged verifier is the one node.sh checked against the manifest and its stamped
	# hash. Files come out of the download without an execute bit, so a copy is run.
	cp "$STAGE/bin/ctrlz-verify" "$STAGE/ctrlz-verify.run" && chmod 0700 "$STAGE/ctrlz-verify.run" || die 'the verifier cannot be prepared'
	check_addrs "$STAGE/ctrlz-verify.run"
	rm -f "$STAGE/ctrlz-verify.run"
fi

# --- the agent's tree is not trusted ------------------------------------------------
# ctrlz-agent owns /var/lib/ctrlz and the two directories under /etc/ctrlz it writes
# to, so it can rename any child of them and put a symbolic link in its place. Root
# runs chown, chmod, rm and install on those paths below, and each of them would
# follow such a link to wherever the agent pointed it (an upgrade is routine, so a
# compromised agent only has to wait). Two defences, both needed:
#   1. the services that run as the agent are stopped first, so nothing can change
#      the tree while this script works in it;
#   2. every path of dirs.conf must be a real directory and not a link, before this
#      script changes anything; the file writes below remove their target first.
# The services are started again by apply_services, or by cleanup when a step fails.
# Everything that only reads or installs packages (accounts, apt, the version floor)
# runs before quiesce, so the usual ways an upgrade fails (a held dpkg lock, a
# package that does not resolve) leave the node as it was.
quiesce() {
	# The P4b units are stopped with them: a slot or the block process that kept running
	# would hold the binary that is about to be replaced. The agent starts the active
	# slot again once its table is in place (p4b-proxy 7.6), so a slot is started again
	# here only by cleanup, when a step has failed.
	for u in $NODE_UNITS; do
		if systemctl is-active --quiet "$u" >/dev/null 2>&1; then
			WAS_ACTIVE="$WAS_ACTIVE $u"
		fi
	done
	# shellcheck disable=SC2086
	systemctl stop $NODE_UNITS >/dev/null 2>&1 || true
	for u in $NODE_UNITS; do
		if systemctl is-active --quiet "$u" >/dev/null 2>&1; then
			die "$u is still running; stop it before the install"
		fi
	done
}

# plain_dirs refuses a link, or anything that is not a directory, where dirs.conf
# names a directory. A path that does not exist yet is made later, by root.
plain_dirs() {
	while read -r path _; do
		case $path in '' | '#'*) continue ;; esac
		[ ! -L "$path" ] || die "$path is a symbolic link; refusing to follow it"
		if [ -e "$path" ] && [ ! -d "$path" ]; then die "$path is not a directory"; fi
	done <"$STAGE/packaging/dirs.conf"
}

# --- accounts ---------------------------------------------------------------------
# Groups, then users, then memberships, in the order of accounts.conf. A user or
# group that exists is kept; the membership of every declared group is then
# compared with the list, because "group ctrlz holds only dns and agent" is a
# property of the host, not of what this script added.
apply_accounts() {
	while read -r kind a b c _; do
		case $kind in '' | '#'*) continue ;; esac
		case $kind in
		group) getent group "$a" >/dev/null || groupadd --system "$a" ;;
		user)
			getent passwd "$a" >/dev/null ||
				useradd --system --no-create-home --home-dir "$c" --shell /usr/sbin/nologin --gid "$b" "$a"
			;;
		member) id -nG "$a" | tr ' ' '\n' | grep -qx "$b" || usermod -aG "$b" "$a" ;;
		*) die "accounts.conf: unknown line" ;;
		esac
	done <"$STAGE/packaging/accounts.conf"

	grep -E '^group ' "$STAGE/packaging/accounts.conf" | while read -r _ g; do
		want=$(grep -E "^member [^ ]+ $g\$" "$STAGE/packaging/accounts.conf" | cut -d' ' -f2 | sort | tr '\n' ',')
		have=$(getent group "$g" | cut -d: -f4 | tr ',' '\n' | grep -v '^$' | sort | tr '\n' ',')
		[ "$want" = "$have" ] || die "group $g has members '$have', expected '$want'"
	done

	# A kept account must be what accounts.conf says: its primary group and a shell
	# that cannot log in. And no other account may have a declared group as its
	# primary group: that is not in the member list of field 4 of /etc/group, yet it
	# has the group's whole access (agent.sock, the group-readable store).
	while read -r kind a b _; do
		[ "$kind" = user ] || continue
		ent=$(getent passwd "$a") || die "user $a is missing"
		[ "$(printf '%s' "$ent" | cut -d: -f4)" = "$(getent group "$b" | cut -d: -f3)" ] || die "user $a has another primary group than $b"
		[ "$(printf '%s' "$ent" | cut -d: -f7)" = /usr/sbin/nologin ] || die "user $a has a shell"
		# A system UID, never 0 (systemd does not ask polkit about root, so a UID 0 agent
		# could run every unit action), and no group beyond the declared ones (docker or
		# lxd would hand a compromised agent root through a socket it can still reach).
		uid=$(printf '%s' "$ent" | cut -d: -f3)
		case $uid in '' | *[!0-9]*) die "user $a has no numeric UID" ;; esac
		smin=$(awk '$1 == "SYS_UID_MIN" { print $2 }' /etc/login.defs 2>/dev/null)
		smax=$(awk '$1 == "SYS_UID_MAX" { print $2 }' /etc/login.defs 2>/dev/null)
		case $smin in '' | *[!0-9]*) smin=100 ;; esac
		case $smax in '' | *[!0-9]*) smax=999 ;; esac
		[ "$smin" -ge 1 ] || smin=1
		{ [ "$uid" -ge "$smin" ] && [ "$uid" -le "$smax" ]; } || die "user $a has UID $uid, outside the system range"
		want=$({
			echo "$b"
			grep -E "^member $a " "$STAGE/packaging/accounts.conf" | cut -d' ' -f3
		} | sort | tr '\n' ',')
		have=$(id -nG "$a" | tr ' ' '\n' | sort | tr '\n' ',')
		[ "$want" = "$have" ] || die "user $a is in the groups '$have', expected '$want'"
	done <"$STAGE/packaging/accounts.conf"
	grep -E '^group ' "$STAGE/packaging/accounts.conf" | while read -r _ g; do
		gid=$(getent group "$g" | cut -d: -f3)
		want=$(grep -E "^user [^ ]+ $g " "$STAGE/packaging/accounts.conf" | cut -d' ' -f2 | sort | tr '\n' ',')
		have=$(getent passwd | awk -F: -v g="$gid" '$4 == g { print $1 }' | sort | tr '\n' ',')
		[ "$want" = "$have" ] || die "group $g is the primary group of '$have', expected '$want'"
	done
}

# hold_services: policy-rc.d is what invoke-rc.d and deb-systemd-invoke ask before a
# maintainer script starts or stops a service; 101 means "forbidden". An
# administrator's own policy-rc.d is set aside and put back by release_services.
hold_services() {
	if [ -e "$PRC" ] || [ -L "$PRC" ]; then
		if ! grep -qF "$PRC_MARK" "$PRC" 2>/dev/null && [ ! -e "$PRC.ctrlz-saved" ]; then
			mv "$PRC" "$PRC.ctrlz-saved"
		fi
	fi
	# The file expires by itself: cleanup removes it on every exit it can catch, but not
	# on SIGKILL, the OOM killer or a power cut, and a forgotten "exit 101" would keep
	# every later security update from restarting its daemon (p4n-W5c-r4-5). After an
	# hour it answers 0 (allowed), long past any apt run, and a later apply.sh removes it.
	printf '#!/bin/sh\n%s\n[ $(( $(date +%%s) - %s )) -lt 3600 ] || exit 0\nexit 101\n' "$PRC_MARK" "$(date +%s)" >"$PRC.new"
	chmod 0755 "$PRC.new"
	mv -f "$PRC.new" "$PRC"
}

# put_chrony_conf writes the node's fixed chrony.conf before the chrony package is
# installed, keeping the host's own file once as chrony.conf.ctrlz-orig. What was
# there is also copied into the staging directory, so a failed apt can put it back.
put_chrony_conf() {
	! pkg_here chrony || CHRONY_WAS_HERE=1
	while read -r src dest mode; do
		case $src in '' | '#'*) continue ;; esac
		[ "$dest" = /etc/chrony/chrony.conf ] || continue
		if [ -e "$dest" ]; then
			cp -p "$dest" "$STAGE/chrony.conf.prev"
			CHRONY_PREV="$STAGE/chrony.conf.prev"
			if [ ! -e "$dest.ctrlz-orig" ]; then
				# It is never copied again once the name is there, so the name must not come first.
				cp -p "$dest" "$dest.ctrlz-orig.new"
				sync "$dest.ctrlz-orig.new" || die "the host's chrony.conf could not be saved to disk"
				mv -f "$dest.ctrlz-orig.new" "$dest.ctrlz-orig"
				sync "${dest%/*}" || die "the host's chrony.conf could not be saved to disk"
				CHRONY_ORIG_NEW=1
			fi
		else
			CHRONY_PREV=none
		fi
		put "$STAGE/packaging/$src" "$dest" "$mode"
	done <"$STAGE/packaging/files.conf"
}

# mask_distribution_unbound masks the distribution's unit (masking works before the
# unit exists) and remembers which masks are new, for revert_pre_apt.
mask_distribution_unbound() {
	! pkg_here unbound || UNBOUND_WAS_HERE=1
	for u in unbound.service unbound-resolvconf.service; do
		[ "$(readlink "/etc/systemd/system/$u" 2>/dev/null)" = /dev/null ] || MASKED_BY_US="$MASKED_BY_US $u"
	done
	systemctl mask unbound.service unbound-resolvconf.service >/dev/null 2>&1 || true
}

# --- packages ---------------------------------------------------------------------
# dry_run FILE...: apt's own answer, changing nothing (-s): do the packages resolve, and
# would it remove anything besides systemd-timesyncd? SIM holds apt's words and REMOVED
# the packages it would take away.
SIM=
REMOVED=
# apt takes the .deb files out of its command line before it looks at the host, so on a host with a
# broken dependency (UNMET) files alone read as no package given and apt refuses before it has looked
# at the files that would mend it. NAMED then holds the first file's own package at its version, which
# asks for nothing more; apt still accepts only when the files mend everything (apply-debs.sh).
UNMET=
NAMED=
name_first() {
	NAMED=
	[ -n "$UNMET" ] || return 0
	# No file is left when the host has all the node's own packages at newer revisions than the
	# bundle's: the second question then names nothing.
	case ${1-} in *.deb) ;; *) return 0 ;; esac
	np=$(dpkg-deb --field "$1" Package) && nv=$(dpkg-deb --field "$1" Version) || die 'a package of the bundle cannot be read'
	NAMED=$np=$nv
}

dry_run() {
	REMOVED=
	name_first "$@"
	# shellcheck disable=SC2086
	SIM=$(DEBIAN_FRONTEND=noninteractive apt-get -s -y --no-install-recommends \
		$APT_OPTS -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 install $NAMED "$@" 2>&1) || return 1
	# Remv and Purg both: a host that purges still prints what it would take away.
	REMOVED=$(printf '%s\n' "$SIM" | sed -n -e 's/^Remv \([^ ]*\).*/\1/p' -e 's/^Purg \([^ ]*\).*/\1/p' | grep -vx 'systemd-timesyncd' || true)
	[ -z "$REMOVED" ]
}

# of_the_node FILE: the package is one the node runs, or is built from the same source as
# one (libunbound8, libnftables1), so the two move together. dpkg leaves Source out when
# it is the package's own name, and adds a version in brackets when that differs.
of_the_node() {
	src=$(dpkg-deb --field "$1" Source) || die 'a package of the bundle cannot be read'
	[ -n "$src" ] || src=$(dpkg-deb --field "$1" Package)
	case ${src%% *} in
	unbound | dns-root-data | chrony | nftables | policykit-1 | polkitd) return 0 ;;
	esac
	return 1
}

# Only what the bundle holds, with apt's network sources off: no index, no mirror,
# no download (T-359). apt resolves the bundle's packages against each other and
# what is installed.
apply_packages() {
	set -- "$STAGE"/debs/*.deb
	[ -e "$1" ] || die 'the bundle holds no packages'

	# A package the host already holds at a newer revision than the bundle's (a
	# security update its own apt took) is left alone: apt refuses a downgrade, and
	# forcing one would undo the update. The floor check below still applies to what
	# is installed in the end.
	n=$#
	while [ "$n" -gt 0 ]; do
		f=$1
		shift
		n=$((n - 1))
		pkg=$(dpkg-deb --field "$f" Package) && bv=$(dpkg-deb --field "$f" Version) || die 'a package of the bundle cannot be read'
		if [ "$(dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null)" = installed ]; then
			iv=$(dpkg-query -W -f='${Version}' "$pkg")
			if dpkg --compare-versions "$iv" gt "$bv"; then
				continue
			fi
		fi
		set -- "$@" "$f"
	done

	if [ $# -gt 0 ]; then
		# chrony and systemd-timesyncd both provide and conflict with time-daemon, and a
		# stock Ubuntu server has timesyncd. It goes out in the same apt transaction that
		# brings chrony in ("systemd-timesyncd-"): apt waits for the dpkg lock for the
		# removal too, and a transaction that fails leaves timesyncd installed. A purge
		# by hand first would run without the lock wait and could not be undone, since
		# with no package source apt cannot find a purged package again (r5-2, r5-3, r5-8).
		if [ "$(dpkg-query -W -f='${db:Status-Status}' systemd-timesyncd 2>/dev/null)" = installed ]; then
			set -- "$@" systemd-timesyncd-
		fi

		# Does apt find every dependency of the host met? It reads no source.
		# shellcheck disable=SC2086
		apt-get check $APT_OPTS -o DPkg::Lock::Timeout=300 >/dev/null 2>&1 || UNMET=yes

		# Ask apt first, changing nothing (-s): do the packages resolve, and what would
		# it remove? Only systemd-timesyncd may go. Everything that can fail on the
		# bundle itself (a gap in the closure, a held package, a package that depends on
		# timesyncd) fails here, before anything on the host has changed.
		if ! dry_run "$@"; then
			# Ubuntu locks the packages of one source to each other: unbound needs
			# libpython3.12t64, that needs exactly its own libpython3.12-stdlib, and so does the
			# host's python3.12, which is in no closure of ours. On a host whose Python is one
			# update behind the bundle, moving the library alone resolves nowhere, although the
			# library the host holds serves unbound as well. So the second question leaves out
			# every installed package that is not the node's own; a missing one still goes in.
			n=$#
			kept=
			while [ "$n" -gt 0 ]; do
				f=$1
				shift
				n=$((n - 1))
				if [ "$f" != systemd-timesyncd- ] && ! of_the_node "$f"; then
					pkg=$(dpkg-deb --field "$f" Package)
					if [ "$(dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null)" = installed ]; then
						kept="$kept $pkg"
						continue
					fi
				fi
				set -- "$@" "$f"
			done
			if ! dry_run "$@"; then
				# Without apt's reason the operator cannot tell what to install or update first.
				printf '%s\n' "$SIM" | awk '/unmet dependencies/ {u = 1} (u || /^(E:|Remv |Purg )/) && n++ < 20 {print "ctrlz-install: apt: " $0}' >&2
				[ -z "$REMOVED" ] || die 'the packages of the bundle would remove other packages; no package was changed'
				die "the packages of the bundle do not resolve; no package was changed. Install or update the packages apt names above from Ubuntu's own archive, then run this again"
			fi
			# `ctrlz-node upgrade os` is what updates these; until then they stay as they are.
			printf 'ctrlz-install: the bundle holds other versions of these packages, and they stay as this host has them:%s\n' "$kept"
		fi
	fi

	# No service may start while the packages install, and the distribution's own
	# configs must not run: chrony's postinst would start chronyd on Ubuntu's NTS pool
	# sources (international NTP traffic) and unbound would start with the stock config
	# on 127.0.0.1:53, both before anything of the node exists. So the node's
	# chrony.conf is in place first (dpkg keeps it, --force-confold), the distribution's
	# Unbound units are masked and a policy-rc.d forbids every start until apt is done.
	# These come after the dry run, so a bundle that does not resolve changes nothing;
	# when apt itself fails, cleanup puts the chrony.conf and the masks back.
	PRE_APT=1
	put_chrony_conf
	mask_distribution_unbound
	hold_services

	if [ $# -gt 0 ]; then
		# The dpkg lock is held for minutes by unattended-upgrades and the apt timers on a
		# stock server: wait for it instead of failing the install.
		# shellcheck disable=SC2086
		DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends \
			$APT_OPTS -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 \
			install $NAMED "$@" >/dev/null || die 'the packages of the bundle did not install'
	fi
	PRE_APT=0
	release_services

	for p in unbound dns-root-data chrony nftables polkitd; do
		[ "$(dpkg-query -W -f='${db:Status-Status}' "$p" 2>/dev/null)" = installed ] || die "package $p is not installed after the bundle"
	done
	v=$(dpkg-query -W -f='${Version}' unbound)
	dpkg --compare-versions "$v" ge "$UNBOUND_FLOOR" || die "unbound $v is under the version floor $UNBOUND_FLOOR"

	# The distribution's own Unbound is not ours: it would listen on 127.0.0.1:53
	# with the distribution's config, outside the agent's supervision. The units of
	# the node are ctrlz-unbound and ctrlz-unbound-free.
	systemctl disable --now unbound.service >/dev/null 2>&1 || true
	systemctl mask unbound.service unbound-resolvconf.service >/dev/null 2>&1 || true
}

# put SRC DEST MODE: root-owned, atomic, so a running reader never sees half a file.
put() {
	mkdir -p "$(dirname "$2")"
	install -m "$3" -o root -g root "$1" "$2.new" && mv -f "$2.new" "$2"
}

apply_binaries() {
	put "$STAGE/bin/ctrlz-node" /usr/local/bin/ctrlz-node 0755
	put "$STAGE/bin/ctrlz-verify" /usr/local/sbin/ctrlz-verify 0755
}

apply_dirs() {
	while read -r path owner group mode; do
		case $path in '' | '#'*) continue ;; esac
		# plain_dirs refused a link before anything changed; -h keeps chown from
		# following one that appeared since.
		[ ! -L "$path" ] || die "$path is a symbolic link; refusing to follow it"
		mkdir -p "$path"
		chown -h "$owner:$group" "$path"
		# Five digits: a four-digit numeric mode keeps the setgid bit a directory inherited
		# from its parent, which would turn 0700 into 2700.
		chmod "0$mode" "$path"
	done <"$STAGE/packaging/dirs.conf"
}

# clean_spool removes what is not a file from the spool. ctrlz-dns can make files there and
# nothing else, but a dns of an older build, taken over, could leave a directory of its own with
# files in it, which the agent (another user) cannot empty and no cap counts. The units are
# stopped here (quiesce), dirs.conf's paths are real directories (plain_dirs), and find and rm
# follow no link.
clean_spool() {
	for d in /var/lib/ctrlz/spool/log /var/lib/ctrlz/spool/cnt /var/lib/ctrlz/spool/bad; do
		find "$d" -mindepth 1 -maxdepth 1 ! -type f -exec rm -rf -- {} + || die "what is not a file in $d could not be removed"
	done
}

# apparmor_active: the kernel enforces AppArmor profiles. aa-enabled says so where it
# exists (the apparmor package, on every Ubuntu 24.04 image); the module parameter is
# the same answer without it.
apparmor_active() {
	if command -v aa-enabled >/dev/null 2>&1; then
		aa-enabled --quiet >/dev/null 2>&1
		return
	fi
	[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ]
}

apply_files() {
	while read -r src dest mode; do
		case $src in '' | '#'*) continue ;; esac
		# chrony.conf went in before the package (put_chrony_conf).
		[ "$dest" != /etc/chrony/chrony.conf ] || continue
		put "$STAGE/packaging/$src" "$dest" "$mode"
	done <"$STAGE/packaging/files.conf"

	# Ubuntu confines /usr/sbin/unbound and /usr/sbin/chronyd with AppArmor profiles;
	# the local additions written above let the two node Unbound units use their own
	# directories and chronyd read the agent's drop-in. Reload the profiles so they
	# are in force before the agent starts either unit. A host with no such profile
	# has nothing to reload.
	# Only where AppArmor is in force: on a host booted without it (apparmor=0, a kernel
	# or a container VPS without the module) there is nothing to reload, the tool may
	# fail, and the install must not stop for that.
	for prof in usr.sbin.unbound usr.sbin.chronyd; do
		if apparmor_active && [ -f "/etc/apparmor.d/$prof" ] && command -v apparmor_parser >/dev/null 2>&1; then
			apparmor_parser -r "/etc/apparmor.d/$prof" || die "the AppArmor profile $prof did not reload"
		fi
	done

	# The free Unbound's CPU ceiling is a quarter of the host: systemd's CPUQuota is
	# per CPU, so it is 25% times the number of CPUs.
	n=$(nproc 2>/dev/null || echo 1)
	case $n in '' | *[!0-9]*) n=1 ;; esac
	mkdir -p /etc/systemd/system/ctrlz-unbound-free.service.d
	printf '[Service]\nCPUQuota=%s%%\n' "$((n * 25))" >/etc/systemd/system/ctrlz-unbound-free.service.d/10-limits.conf
	chmod 0644 /etc/systemd/system/ctrlz-unbound-free.service.d/10-limits.conf
	put_dns_memory_limit
}

# put_dns_memory_limit writes GOMEMLIMIT for ctrlz-dns from the memory of this host, in every
# mode, so a node installed before it had one gets it from its first upgrade. MemoryMax is in
# the unit itself, where systemd takes a percentage; the Go runtime does not. A host whose
# memory was resized gets the new value from its next install or upgrade. A rollback to a
# build without the ceiling leaves this soft limit in place, which stops nothing.
put_dns_memory_limit() {
	kb=$(sed -n 's/^MemTotal:[[:space:]]*\([0-9][0-9]*\) kB$/\1/p' /proc/meminfo) || kb=
	case $kb in '' | *[!0-9]*) die 'the memory of this host could not be read from /proc/meminfo' ;; esac
	mkdir -p /etc/systemd/system/ctrlz-dns.service.d
	printf '[Service]\nEnvironment=GOMEMLIMIT=%sMiB\n' "$((kb * DNS_GOMEMLIMIT_PERCENT / 100 / 1024))" >/etc/systemd/system/ctrlz-dns.service.d/10-limits.conf
	chmod 0644 /etc/systemd/system/ctrlz-dns.service.d/10-limits.conf
}

# --- identity and configuration (first install only) ---------------------------
apply_identity() {
	K=/var/lib/ctrlz/keys
	[ -d "$K" ] && [ ! -L "$K" ] || die "$K is not a plain directory"
	# An earlier key or an unfinished enrolment is never carried over: the agent
	# makes a fresh key for every Enroll (T-078). rm removes a link itself and does
	# not follow it.
	rm -f "$K/node.key" "$K/node.crt" "$K/enroll.pending" "$K/enroll.token"
	hubcfg=$HUB
	case $HUB in
	\[*) ;;
	*:*:*) hubcfg="[$HUB]" ;;
	esac
	cat >/etc/ctrlz/agent.conf.new <<EOF
# Written by the install (p4-nodes 4.2); read by the agent and by dns.
hub=$hubcfg
dns_bind_ip=$DNS_BIND
dns_advertised_ip=$DNS_ADV
proxy_bind_ip=$PROXY_BIND
proxy_advertised_ip=$PROXY_ADV
EOF
	[ -z "$FREE_BIND" ] || printf 'free_bind_ip=%s\nfree_advertised_ip=%s\n' "$FREE_BIND" "$FREE_ADV" >>/etc/ctrlz/agent.conf.new
	[ -z "$FREE_OUT" ] || printf 'free_outgoing_interface=%s\n' "$FREE_OUT" >>/etc/ctrlz/agent.conf.new
	[ -z "$PANEL_ADDRS" ] || printf 'panel_addrs=%s\n' "$PANEL_ADDRS" >>/etc/ctrlz/agent.conf.new
	chmod 0644 /etc/ctrlz/agent.conf.new
	mv -f /etc/ctrlz/agent.conf.new /etc/ctrlz/agent.conf

	# Files the agent reads: the trusted root (its hash was checked against the
	# install command), the node CA and the hub key pin (fetched under that pin).
	# The root is also kept root-owned, where the upgrade verifies against it and
	# the agent cannot write.
	# Every file goes in as a fresh one: the target is removed first, so a link the
	# agent left there is replaced and never written through.
	put_agent "$ROOT_JSON" "$K/root.json"
	put_agent "$NODE_CA" "$K/node_ca.pem"
	printf '%s\n' "$PIN" >"$STAGE/hub.pin.tmp"
	put_agent "$STAGE/hub.pin.tmp" "$K/hub.pin"
	rm -f "$STAGE/hub.pin.tmp"
	put "$ROOT_JSON" /etc/ctrlz/root.json 0644
	if [ -n "$TOKEN_FILE" ]; then
		# The enrolment token the agent sends once with Enroll, and deletes after.
		put_agent "$TOKEN_FILE" "$K/enroll.token"
	fi
}

# put_agent SRC DEST: a file of the agent's keys directory, 0600, as a new file.
put_agent() {
	rm -f "$2"
	install -m 0600 -o ctrlz-agent -g ctrlz "$1" "$2"
}

# apport (a stock Ubuntu Server has it) makes kernel.core_pattern a pipe to its own
# handler, which the agent refuses: it will not start either Unbound while a core
# could be kept (SC 5.2a). The service is stopped and masked so it cannot put its
# pattern back at boot, and 60-ctrlz.conf sets the pattern the agent accepts.
mask_apport() {
	for d in /usr/lib/systemd/system /lib/systemd/system /etc/systemd/system; do
		if [ -e "$d/apport.service" ]; then
			systemctl disable --now apport.service >/dev/null 2>&1 || true
			systemctl mask apport.service >/dev/null 2>&1 || true
			return 0
		fi
	done
}

apply_kernel() {
	mask_apport
	modprobe nf_conntrack >/dev/null 2>&1 || true
	sysctl -p /etc/sysctl.d/60-ctrlz.conf >/dev/null || die 'the sysctl settings of the node did not apply'
}

# restart_stale_unbound restarts a node Unbound whose running binary is gone from disk.
# The package upgrade replaced /usr/sbin/unbound, but the process keeps serving the old
# code; the agent only finds the unit active and reloads its config, which keeps the
# executable. The floor check passes on the installed version, so without this a fixed
# package would leave the vulnerable process answering until the next reboot (r5-7).
# It looks at the running process and not at a flag of this run, so a run that was
# killed after apt and is repeated still restarts it. A unit the agent has not started
# has no process and is left alone.
#
# A library counts as much as the binary: the bundle's closure for unbound carries
# libssl3t64 (DNSSEC crypto), libevent and others, and a fix that ships only in one of
# them leaves /usr/sbin/unbound untouched while the process keeps the deleted old
# mapping (p4n-W5c-r6-6). So a mapped file under a system directory that is gone from
# disk marks the process stale too. Other deleted mappings (/dev/zero, memfd, SysV
# shared memory, a file in /tmp) are not ours to act on.
stale_process() {
	case $(readlink "/proc/$1/exe" 2>/dev/null) in
	*' (deleted)') return 0 ;;
	esac
	grep -qE ' /(usr|lib|lib64|bin|sbin|opt)/.* \(deleted\)$' "/proc/$1/maps" 2>/dev/null
}

restart_stale_unbound() {
	for u in ctrlz-unbound.service ctrlz-unbound-free.service; do
		pid=$(systemctl show -p MainPID --value "$u" 2>/dev/null) || continue
		case $pid in '' | 0 | *[!0-9]*) continue ;; esac
		if stale_process "$pid"; then
			systemctl restart "$u" >/dev/null || die "$u could not be restarted on the new unbound"
		fi
	done
}

# reset_unbound_conf stops the two node Unbounds and removes the files the agent
# rendered for them. The agent refuses a file whose pinned settings differ from what its
# own binary renders (a limit changed behind its back must never be put back silently),
# and the two authorised changes look exactly like that to it: a repeat install with
# another --free-outgoing-ip (agent.conf, which the agent renders as outgoing-interface)
# and an upgrade whose bundle changes the template or a limit. Without this the agent
# would keep refusing its own old file: no start, no reload, the do-not-query list that
# keeps the node's own addresses out of the upstreams never updated again
# (p4n-MC-r1-6). The agent is stopped (quiesce) and writes the files afresh when it
# starts the units (before an enrolment is approved too: boot starts them first, so a
# repeat install does not leave the node without a resolver while it waits); a change
# made outside install and upgrade is still refused.
# The units are stopped, not restarted, because a restart needs the file this removes
# and because reload_keep_cache does not rebind sockets or change the outgoing interface.
reset_unbound_conf() {
	systemctl stop ctrlz-unbound.service ctrlz-unbound-free.service >/dev/null 2>&1 || true
	for u in ctrlz-unbound.service ctrlz-unbound-free.service; do
		if systemctl is-active --quiet "$u" >/dev/null 2>&1; then
			die "$u is still running; it could not be stopped for a new configuration"
		fi
	done
	# plain_dirs has refused a link or a non-directory at /etc/ctrlz/unbound; rm
	# removes a name and never follows it.
	rm -f /etc/ctrlz/unbound/identified.conf /etc/ctrlz/unbound/free.conf
}

apply_services() {
	systemctl daemon-reload
	restart_stale_unbound
	# The run directories of P4b (p4b-proxy 3.3) are made before any unit that needs one.
	if command -v systemd-tmpfiles >/dev/null 2>&1; then
		systemd-tmpfiles --create /etc/tmpfiles.d/ctrlz.conf >/dev/null 2>&1 || die 'the run directories could not be made'
	fi
	# The Unbound units and the Xray slots are not enabled: the agent starts them after
	# its checks.
	# shellcheck disable=SC2086
	systemctl enable $ENABLED_UNITS chrony.service >/dev/null 2>&1 || die 'enabling the units failed'
	# chrony.service conflicts with systemd-timesyncd, which apt removed with its package;
	# a copy of it that was still running is stopped here.
	systemctl stop systemd-timesyncd.service >/dev/null 2>&1 || true
	systemctl restart chrony.service >/dev/null 2>&1 || true
	# restart, in both modes: quiesce stopped them, and a repeat install has replaced
	# the binary and (in install mode) the identity files, which a unit that kept
	# running would not see until its next restart. dns and the agent start without
	# relying on an order: dns serves plain DNS from its last image until the agent
	# hands it a NodeConfig, and the agent restarts dns when that NodeConfig changes
	# what dns bound (7.3).
	# shellcheck disable=SC2086
	systemctl restart $ENABLED_UNITS || die 'starting the units failed'
	# The path unit of the node's own upgrade is root's and only starts ctrlz-upgrade.service, which may
	# be the very process running this script: only the path unit is restarted, so a changed unit file
	# takes effect, and the service is never stopped. A rollback to a build that never installed the unit
	# leaves things as they are.
	if [ -e /etc/systemd/system/ctrlz-upgrade.path ]; then
		systemctl enable ctrlz-upgrade.path >/dev/null 2>&1 || die 'enabling the upgrade path unit failed'
		systemctl restart ctrlz-upgrade.path || die 'starting the upgrade path unit failed'
	fi
	# Enabled for the resume at boot of a run that was cut; it is never started or restarted here, and
	# its conditions make a boot with no note of a cut run start nothing.
	if [ -e /etc/systemd/system/ctrlz-upgrade.service ]; then
		systemctl enable ctrlz-upgrade.service >/dev/null 2>&1 || die 'enabling the upgrade unit failed'
	fi
}

# The root-owned copies of node bundles that `ctrlz-node upgrade` and P7's rollback install from
# without asking the agent's directory (p6-ops 7.3): this bundle and the one that ran before it,
# each with its manifest. The copy of the new one is made before anything of the host changes, so a
# disk that cannot hold it stops the run while the node is still as it was; the older ones are
# removed only once the new version is written.
KEEP=/var/lib/ctrlz-upgrade/node
PREV_VERSION=

# A name is read as proof that what stands under it is whole: the upgrade unit resumes a cut run when
# both kept copies are there, and takes node.running as proof that the build is in. ext4 can put a new
# name in its journal before the data of the files under it is written, so after a power cut the name
# is there and the files are empty. Each such name is therefore given only after its content is on
# disk, and the name itself is flushed before anything relies on it. `sync FILE` is fsync of that one
# file or directory; `sync -f` flushes the whole file system a path is on. Both report a write error,
# which plain `sync` does not.

keep_copy() {
	# The version that ran before is the running one, which after a rollback is below the floor.
	for f in /etc/ctrlz/versions/node.running /etc/ctrlz/versions/node; do
		if [ -f "$f" ]; then
			PREV_VERSION=$(sed -n '1p' "$f")
			case $PREV_VERSION in '' | *[!0-9]*) PREV_VERSION= ;; esac
			break
		fi
	done
	for d in /var/lib/ctrlz-upgrade "$KEEP"; do
		[ ! -L "$d" ] || die "$d is a symbolic link; refusing to follow it"
		[ ! -e "$d" ] || [ -d "$d" ] || die "$d is not a directory"
	done
	# The directory above is 0710 with group ctrlz, as dirs.conf has it: the agent passes through it to read
	# result.json (p7-admin-ops 10.3). The kept copies are 0700 and nobody's but root's.
	install -d -m 0710 -o root -g ctrlz /var/lib/ctrlz-upgrade || die 'the directory of the kept bundles could not be made'
	install -d -m 0700 -o root -g root "$KEEP" || die 'the directory of the kept bundles could not be made'
	[ -f "$STAGE/manifest.json" ] || die 'the staging directory holds no manifest to keep'
	rm -rf "$KEEP/$VERSION.new"
	mkdir -m 0700 "$KEEP/$VERSION.new" || die 'the copy of the bundle could not be made'
	cp -a "$STAGE/." "$KEEP/$VERSION.new/" || { rm -rf "$KEEP/$VERSION.new"; die 'the copy of the bundle could not be kept'; }
	# The script's own scratch in the staging directory is not part of the bundle: ctrlz-verify kept holds a
	# copy to its manifest and refuses any file the manifest does not list, so a copy that carried
	# chrony.conf.prev could never be rolled back to.
	rm -f "$KEEP/$VERSION.new/chrony.conf.prev"
	# Before the rename: the name $KEEP/$VERSION says the copy is whole (p7-admin-ops 10.3.1).
	sync -f "$KEEP/$VERSION.new" || { rm -rf "$KEEP/$VERSION.new"; die 'the copy of the bundle could not be flushed to disk'; }
	rm -rf "$KEEP/$VERSION"
	mv "$KEEP/$VERSION.new" "$KEEP/$VERSION"
	# The copy of the build that ran before is the way back, and a copy that a script from before P7 made
	# still holds the same scratch file (that script copied the whole staging directory and never removed
	# it), so the first rollback onto it would be refused as not what root installed. The name is this
	# script's own, and the directory is root's (0700); a link is never followed.
	if [ -n "$PREV_VERSION" ] && [ "$PREV_VERSION" != "$VERSION" ] && [ -d "$KEEP/$PREV_VERSION" ] && [ ! -L "$KEEP/$PREV_VERSION" ]; then
		rm -f "$KEEP/$PREV_VERSION/chrony.conf.prev"
	fi
	# The new name and the removal just above, both before the caller stops a service. A scratch file
	# that came back after a power cut would make ctrlz-verify refuse the way back.
	sync -f "$KEEP" || die 'the kept copy of the bundle could not be flushed to disk'
}

# prune_copies keeps this version and the one that ran before it, and removes every other name.
prune_copies() {
	for d in "$KEEP"/* "$KEEP"/.[!.]*; do
		[ -e "$d" ] || continue
		n=${d##*/}
		case $n in
		"$VERSION" | "$PREV_VERSION") ;;
		*) rm -rf "$d" ;;
		esac
	done
}

# write_version FILE VERSION: a version file by a rename, so a reader sees the old number or the new one.
write_version() {
	printf '%s\n' "$2" >"$1.new"
	chmod 0644 "$1.new"
	# A first install renames over no file, and ext4 then does not flush for us: an empty version file
	# refuses every later upgrade.
	sync "$1.new" || die 'a version file could not be flushed to disk'
	mv -f "$1.new" "$1"
	sync "${1%/*}" || die 'a version file could not be flushed to disk'
}

# flush_host puts what the run installed on disk before a version file or a removed copy says it is
# in: binaries, units, configuration, keys and the agent's directories. A new file has no rename over
# an old one that would flush it.
flush_host() {
	sync -f /usr/local/bin /usr/local/sbin /etc /var/lib/ctrlz /var/lib/ctrlz-upgrade ||
		die 'what was installed could not be flushed to disk; the version was not recorded'
}

apply_version() {
	# Written last, so a failed run leaves the old version and can be run again. The floor is
	# written first and the running version after it, so the floor is never below what runs. The
	# upgrade reads the running one to refuse anything not above it, and ctrlz-verify the floor to
	# refuse a rollback (SC 13, p7-admin-ops 10.3).
	flush_host
	write_version /etc/ctrlz/versions/node "$VERSION"
	write_version /etc/ctrlz/versions/node.running "$VERSION"
	prune_copies
}

# apply_rollback_version records that the node runs VERSION again. The floor stays where it is: a
# build that was rolled back from must not be replaced by an older signed bundle that a later root
# would still take. The kept copy of the version that was left goes, so that a second rollback finds
# none, and nothing else is pruned: the copy of VERSION is the one in use.
apply_rollback_version() {
	flush_host
	write_version /etc/ctrlz/versions/node.running "$VERSION"
	[ ! -L "$KEEP/$LEAVING" ] || return 0
	# The copy leaves its name by one rename and is deleted after that: the unit takes "the copy is gone"
	# as proof that the rollback finished, and a plain rm -rf cut half way would leave a partial copy that
	# fails ctrlz-verify kept and turns a finished rollback into FAILED kept_copy. A half-deleted dot name
	# is removed by prune_copies at the next upgrade.
	[ -e "$KEEP/$LEAVING" ] || return 0
	rm -rf "${KEEP:?}/.$LEAVING.gone"
	mv "$KEEP/$LEAVING" "$KEEP/.$LEAVING.gone"
	rm -rf "${KEEP:?}/.$LEAVING.gone"
}

# wait_dpkg_lock waits (at most DPKG_LOCK_WAIT seconds) until no other apt or dpkg holds the frontend
# lock: a dpkg at work keeps a journal too, which must not be taken for one that was interrupted. apt
# and dpkg take the lock with fcntl record locks, which flock(1) does not see (apply-debs.sh).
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
		[ "$n" -lt "$DPKG_LOCK_WAIT" ] || die "another apt or dpkg run holds the package lock (waited ${DPKG_LOCK_WAIT} s): nothing was changed, try again later"
		sleep 1
	done
}

# refuse_interrupted_dpkg: a killed dpkg leaves its journal, on which apt's real run stops and a dry
# run does not. Without this look the run would add the accounts, put chrony.conf and the masks in
# place and only then fail.
refuse_interrupted_dpkg() {
	wait_dpkg_lock
	for f in /var/lib/dpkg/updates/*; do
		case ${f##*/} in
		*[!0-9]*) ;;
		*)
			printf 'ctrlz-install: dpkg was interrupted before this run (a power cut or a killed run); nothing was changed. Finish that, then run this again:\n' >&2
			printf 'ctrlz-install:   sudo dpkg --configure -a\n' >&2
			exit 1
			;;
		esac
	done
}

# The order matters: accounts and packages first, with the services still running (a
# failure there leaves the node as it was); then the services stop and the agent's tree
# is touched; accounts before the directories that name them, packages
# before the files that overwrite their conffiles, everything before the services.
if [ "$MODE" = rollback ]; then
	# The accounts and packages of the build that is left stay: nothing a later build added is
	# removed by going back, and nothing is installed from the network or the packages. The kept
	# copy is the stage, and was checked by ctrlz-verify kept before this ran.
	quiesce
	plain_dirs
	apply_binaries
	apply_dirs
	clean_spool
	apply_files
	reset_unbound_conf
	apply_kernel
	apply_services
	apply_rollback_version
	printf 'ctrlz-install: node bundle %s rollback\n' "$VERSION"
	exit 0
fi
refuse_interrupted_dpkg
apply_accounts
apply_packages
keep_copy
quiesce
plain_dirs
apply_binaries
apply_dirs
clean_spool
apply_files
[ "$MODE" != install ] || apply_identity
reset_unbound_conf
apply_kernel
apply_services
apply_version

printf 'ctrlz-install: node bundle %s %s\n' "$VERSION" "$MODE"
if [ "$MODE" = install ]; then
	printf 'The agent prints its key fingerprint and its four addresses to the journal:\n  journalctl -u ctrlz-agent\nCompare them in the admin page before you confirm the node.\n'
fi
