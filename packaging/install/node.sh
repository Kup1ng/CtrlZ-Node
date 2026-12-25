#!/bin/sh
# node.sh installs a Ctrl Z node (p4-nodes 4.2 steps 1 and 2). The admin pastes the
# command the panel shows:
#
#   printf %s '<token>' | sudo sh /tmp/ctrlz-node.sh --hub HOST --pin sha256//SPKI \
#       --token-stdin --root SHA256 --dns-bind-ip A --dns-advertised-ip B \
#       --proxy-bind-ip C --proxy-advertised-ip D \
#       [--free-bind-ip E --free-advertised-ip F] [--fleet-dns-ips A,B,...]
#
# --fleet-dns-ips is the advertised DNS addresses of the other enrolled nodes (p6-ops 9.6,
# T-561). It is used for one refusal only, made before anything is fetched: the host's own
# resolver may not name this node's addresses or one of those, because a node that asks
# itself or a node of the fleet for names is answered by the free path and the query comes
# back to it (shared contract 5.2a). After a good install the host's own downloads are
# turned off, because a node downloads from the panel only. scripts/install/server.sh of
# the Panel does the same two things, so both doors give one host.
#
# The optional third address (D82, shared contract 5.2b) serves free Plain DNS and nothing
# else. Both of its options are given or neither: the script refuses one without the other.
#
# The command checked this script's own SHA-256 first. From here the order is the
# design: refuse anything but Ubuntu 24.04 before any change; under the hub's key
# pin fetch root.json and check it against --root before anything else; then the
# node CA, ctrlz-verify (checked against the SHA-256 the release job wrote into
# this file) and the bundle; ctrlz-verify checks the signatures against that root
# and every file against the manifest; only then does anything install, by
# apply.sh from the bundle. The binary being installed never verifies itself.
#
# The token goes in on stdin, into a file of mode 0600 on /run (memory), and to
# curl only as -H @file. It is in no argument, no environment of a child and no
# log; this script prints nothing it read.
set -eu
umask 077
# No pathname expansion anywhere: the resolver files and the options are data, and a star in a
# line must stay a character, not be matched against the root caller's working directory.
set -f
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

# Stamped by the release job (ctrlz-bundle build).
VERIFY_SHA256='@CTRLZ_VERIFY_SHA256@'
BUNDLE_VERSION='@CTRLZ_BUNDLE_VERSION@'

die() {
	printf 'ctrlz-install: %s\n' "$*" >&2
	exit 1
}

WORK=
TOK=
cleanup() {
	[ -z "$TOK" ] || rm -rf "$TOK"
	[ -z "$WORK" ] || rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# --- 1. what this host is, before anything else -------------------------------------
# Plan "نصب نود": Ubuntu 24.04 only, every other release is refused here, before a
# token is read, a file is made or a byte is fetched.
os_field() {
	grep -m1 "^$1=" /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d "\"'"
}
[ "$(os_field ID)" = ubuntu ] && [ "$(os_field VERSION_ID)" = 24.04 ] || die 'this host is not Ubuntu 24.04; nothing was changed'
[ "$(dpkg --print-architecture 2>/dev/null)" = amd64 ] || die 'this host is not amd64; nothing was changed'
[ "$(id -u)" = 0 ] || die 'must run as root'
case $VERIFY_SHA256 in *[!0-9a-f]* | '') die 'this script was not stamped by the release job' ;; esac
[ "${#VERIFY_SHA256}" = 64 ] || die 'this script was not stamped by the release job'
case $BUNDLE_VERSION in '' | *[!0-9]*) die 'this script was not stamped by the release job' ;; esac

# --- 2. arguments -----------------------------------------------------------------
HUB=
PIN=
ROOT_SHA=
TOKEN_STDIN=
DNS_BIND=
DNS_ADV=
PROXY_BIND=
PROXY_ADV=
FREE_BIND=
FREE_ADV=
FREE_OUT=
PANEL_ADDRS=
FLEET=
while [ $# -gt 0 ]; do
	case $1 in
	--token-stdin)
		TOKEN_STDIN=1
		shift
		continue
		;;
	esac
	[ $# -ge 2 ] || die "option $1 needs a value"
	case $1 in
	--hub) HUB=$2 ;;
	--pin) PIN=$2 ;;
	--root) ROOT_SHA=$2 ;;
	--dns-bind-ip) DNS_BIND=$2 ;;
	--dns-advertised-ip) DNS_ADV=$2 ;;
	--proxy-bind-ip) PROXY_BIND=$2 ;;
	--proxy-advertised-ip) PROXY_ADV=$2 ;;
	--free-bind-ip) FREE_BIND=$2 ;;
	--free-advertised-ip) FREE_ADV=$2 ;;
	--free-outgoing-ip) FREE_OUT=$2 ;;
	--panel-addrs) PANEL_ADDRS=$2 ;;
	--fleet-dns-ips) FLEET=$2 ;;
	*) die 'unknown option (the token is read from stdin only)' ;;
	esac
	shift 2
done
[ -n "$TOKEN_STDIN" ] || die '--token-stdin is required'
[ -n "$HUB" ] && [ -n "$PIN" ] && [ -n "$ROOT_SHA" ] || die '--hub, --pin and --root are required'
# In a bracket expression the "]" comes first and the "[" and "-" are literal.
case $HUB in *[!]0-9A-Za-z.:[-]*) die 'bad --hub' ;; esac
case $PIN in sha256//*) ;; *) die 'bad --pin' ;; esac
case ${PIN#sha256//} in '' | *[!A-Za-z0-9+/=]*) die 'bad --pin' ;; esac
case $ROOT_SHA in *[!0-9a-f]* | '') die 'bad --root' ;; esac
[ "${#ROOT_SHA}" = 64 ] || die 'bad --root'

# The four addresses end up in /etc/ctrlz/agent.conf, which the agent parses line by
# line. A value is an address by its characters or it is refused, here, before a token
# is read or a byte fetched; apply.sh checks again.
is_ip() {
	case $1 in '' | *[!0-9a-fA-F:.]*) return 1 ;; esac
	case $1 in *.* | *:*) return 0 ;; esac
	return 1
}
[ -n "$DNS_ADV" ] || DNS_ADV=$DNS_BIND
[ -n "$PROXY_ADV" ] || PROXY_ADV=$PROXY_BIND
for a in "$DNS_BIND" "$DNS_ADV" "$PROXY_BIND" "$PROXY_ADV"; do
	is_ip "$a" || die 'the four addresses (--dns-bind-ip, --dns-advertised-ip, --proxy-bind-ip, --proxy-advertised-ip) must be IP addresses'
done
# The third address is both or neither (the hub refuses half a pair too), and it is never
# one of the node's other addresses: the node tells the free listener from the identified
# one by the address a packet arrives on.
if [ -n "$FREE_BIND" ] || [ -n "$FREE_ADV" ]; then
	[ -n "$FREE_BIND" ] && [ -n "$FREE_ADV" ] || die '--free-bind-ip and --free-advertised-ip are given together or not at all'
	is_ip "$FREE_BIND" && is_ip "$FREE_ADV" || die 'the free addresses (--free-bind-ip, --free-advertised-ip) must be IP addresses'
	[ "$FREE_BIND" != "$DNS_BIND" ] && [ "$FREE_BIND" != "$PROXY_BIND" ] && [ "$FREE_ADV" != "$DNS_ADV" ] && [ "$FREE_ADV" != "$PROXY_ADV" ] || die 'a free address equals a dns or proxy address'
	[ "$FREE_OUT" != "$FREE_BIND" ] && [ "$FREE_OUT" != "$FREE_ADV" ] || die '--free-outgoing-ip is a free address'
fi
[ -z "$FREE_OUT" ] || is_ip "$FREE_OUT" || die 'bad --free-outgoing-ip'
case $PANEL_ADDRS in *[!0-9a-fA-F:.,]*) die 'bad --panel-addrs' ;; esac
# The same characters server.sh accepts, and no empty element: the list is split on commas
# below, where the shell would drop an empty one.
case $FLEET in *[!0-9a-fA-F:.,]*) die 'bad --fleet-dns-ips' ;; esac
case $FLEET in , | ,* | *, | *,,*) die 'bad --fleet-dns-ips' ;; esac

# >>> resolver check (scripts/install/server.sh of the Panel holds the same block; a test cuts it out of this file)
# The host's resolver files are the host's, so what they say is judged by the value it names
# and not by its spelling: the loop of shared contract 5.2a needs an address to be found
# whether it is written 2001:DB8::1, 2001:db8:0:0:0:0:0:1, [2001:db8::1] or fe80::1%eth0,
# and ::ffff:192.0.2.1 is the IPv4 address 192.0.2.1. canon sets CANON to that form or
# returns 1. An IPv4 octet with a leading zero is refused, not read: glibc's inet_aton reads
# it as octal, and a value that two readers read differently is no value to compare.
canon4() {
	case $1 in '' | *[!0-9.]* | .* | *. | *..*) return 1 ;; esac
	_ifs=$IFS
	IFS=.
	# shellcheck disable=SC2086
	set -- $1
	IFS=$_ifs
	[ $# -eq 4 ] || return 1
	for _o in "$@"; do
		case $_o in '' | 0?* | ????*) return 1 ;; esac
		[ "$_o" -le 255 ] || return 1
	done
	CANON=$1.$2.$3.$4
}

# groups STRING: sets GCOUNT to the number of colon-separated groups of STRING, each 1 to 4
# hex digits, and GLIST to them, each without leading zeros, one space apart. Returns 1 on
# any other shape.
groups() {
	GCOUNT=0
	GLIST=
	[ -n "$1" ] || return 0
	_ifs=$IFS
	IFS=:
	# shellcheck disable=SC2086
	set -- $1
	IFS=$_ifs
	for _g in "$@"; do
		case $_g in '' | *[!0-9a-f]* | ?????*) return 1 ;; esac
		while :; do
			case $_g in 0?*) _g=${_g#0} ;; *) break ;; esac
		done
		GLIST="$GLIST $_g"
		GCOUNT=$((GCOUNT + 1))
	done
	GLIST=${GLIST# }
}

canon6() {
	_a=$1
	case $_a in *:::* | *[!0-9a-f:.]*) return 1 ;; esac
	# One colon at an end is no group; two are the "::" of a zero run.
	case $_a in :[!:]* | *[!:]:) return 1 ;; esac
	case $_a in
	*.*)
		# An IPv4 tail becomes its two hexadecimal groups.
		canon4 "${_a##*:}" || return 1
		_t=$CANON
		_ifs=$IFS
		IFS=.
		# shellcheck disable=SC2086
		set -- $_t
		IFS=$_ifs
		_a=${_a%:*}:$(printf '%x:%x' $(($1 * 256 + $2)) $(($3 * 256 + $4)))
		;;
	esac
	case $_a in
	*::*::*) return 1 ;;
	*::*)
		groups "${_a%%::*}" || return 1
		_l=$GLIST
		_lc=$GCOUNT
		groups "${_a#*::}" || return 1
		_r=$GLIST
		_rc=$GCOUNT
		[ $((_lc + _rc)) -le 7 ] || return 1
		_z=
		_n=$((8 - _lc - _rc))
		while [ "$_n" -gt 0 ]; do
			_z="$_z 0"
			_n=$((_n - 1))
		done
		_all="$_l$_z $_r"
		;;
	*)
		groups "$_a" || return 1
		[ "$GCOUNT" -eq 8 ] || return 1
		_all=$GLIST
		;;
	esac
	# shellcheck disable=SC2086
	set -- $_all
	[ $# -eq 8 ] || return 1
	if [ "$1.$2.$3.$4.$5.$6" = 0.0.0.0.0.ffff ]; then
		_h=$((0x$7))
		_k=$((0x$8))
		CANON=$((_h / 256)).$((_h % 256)).$((_k / 256)).$((_k % 256))
		return 0
	fi
	CANON=$1:$2:$3:$4:$5:$6:$7:$8
}

canon() {
	_c=$(printf '%s' "$1" | tr 'A-F' 'a-f')
	_c=${_c%%[%]*}
	case $_c in \[*\])
		_c=${_c#\[}
		_c=${_c%\]}
		;;
	esac
	case $_c in
	*:*) canon6 "$_c" ;;
	*) canon4 "$_c" ;;
	esac
}

# check_resolver FILE...: the host may not use as its resolver an address of this node or the
# DNS address of another node of the fleet. The files are arguments and not paths in the
# body, so that a test runs this very text on files of its own.
#
# An address of the options, a --fleet-dns-ips entry and a nameserver line that cannot be put in
# the one form are all refused, because a value two readers read differently is not compared.
check_resolver() {
	_files=$*
	_own=" "
	for _a in "$DNS_BIND" "$DNS_ADV" "$PROXY_BIND" "$PROXY_ADV" "$FREE_BIND" "$FREE_ADV"; do
		[ -n "$_a" ] || continue
		canon "$_a" || die 'an address of the options is not an address'
		_own="$_own$CANON "
	done
	_fleet=" "
	if [ -n "$FLEET" ]; then
		_ifs=$IFS
		IFS=,
		# The characters were checked at the option: no glob and no space can be in the value.
		# shellcheck disable=SC2086
		set -- $FLEET
		IFS=$_ifs
		for _a in "$@"; do
			canon "$_a" || die 'bad --fleet-dns-ips'
			_fleet="$_fleet$CANON "
		done
	fi
	# A resolver file name has no space or glob character: the caller's two constants.
	# shellcheck disable=SC2086
	for _f in $_files; do
		[ -r "$_f" ] || continue
		# At most 64 KiB, and a line is read as a resolver does: the word, then the address.
		_lines=$(head -c 65536 "$_f" | tr -d '\r')
		_nl='
'
		_ifs=$IFS
		IFS=$_nl
		for _l in $_lines; do
			IFS=$_ifs
			# shellcheck disable=SC2086
			set -- $_l
			if [ "${1:-}" = nameserver ] && [ -n "${2:-}" ]; then
				canon "$2" || die "a nameserver line of $_f is not an address this script can compare; nothing was changed"
				case $_own in *" $CANON "*) die "the host's resolver ($_f) names an address of this node, $CANON; a node must not ask itself for names. Nothing was changed" ;; esac
				case $_fleet in *" $CANON "*) die "the host's resolver ($_f) names the DNS address of a node of the fleet, $CANON. Nothing was changed" ;; esac
			fi
			IFS=$_nl
		done
		IFS=$_ifs
	done
}
# <<< resolver check
# Before the token is read, a file is made or a byte is fetched.
check_resolver /run/systemd/resolve/resolv.conf /etc/resolv.conf

# The host's own downloads (p6-ops 9.6, question 5): a node downloads from the panel only, and
# the `os` class replaces these. Each unit is masked, which stops it and keeps a package's
# postinst from enabling it again. The directories are arguments so that a test runs this
# very text on a tree of its own.
# >>> host downloads
DOWNLOAD_UNITS="apt-daily.timer apt-daily.service apt-daily-upgrade.timer apt-daily-upgrade.service motd-news.timer motd-news.service esm-cache.service apt-news.service update-notifier-motd.timer update-notifier-motd.service fwupd-refresh.timer fwupd-refresh.service update-notifier-download.timer update-notifier-download.service"

# snapd_off: an administrator masked the snap daemon, so nothing starts it, and it does not run. It then refreshes nothing, and its
# client finds nobody to ask for a hold. One that is only disabled comes back: snapd.seeded.service starts its socket at the next boot.
snapd_off() {
	[ "$(systemctl is-enabled snapd.service 2>/dev/null </dev/null)" = masked ] || return 1
	! systemctl is-active --quiet snapd.service >/dev/null 2>&1 </dev/null
}

stop_host_downloads() {
	_failed=
	for _u in $DOWNLOAD_UNITS; do
		_found=
		for _d in "$@"; do
			if [ -e "$_d/$_u" ] || [ -L "$_d/$_u" ]; then _found=1; fi
		done
		[ -n "$_found" ] || continue
		systemctl mask --now "$_u" >/dev/null 2>&1 </dev/null || _failed="$_failed $_u"
	done
	if command -v snap >/dev/null 2>&1; then
		snap refresh --hold >/dev/null 2>&1 </dev/null || snapd_off || _failed="$_failed snap-refresh-hold"
	fi
	[ -z "$_failed" ] || die "the node is installed, but the host's own downloads could not be turned off:$_failed"
}
# <<< host downloads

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

# The address curl dials: host, host:port, [v6] or [v6]:port, and a bare IPv6 is bracketed.
case $HUB in
\[*\]:*) HUB_ADDR=$HUB ;;
\[*\]) HUB_ADDR=$HUB:9443 ;;
*:*:*)
	HUB="[$HUB]"
	HUB_ADDR=$HUB:9443
	;;
*:*) HUB_ADDR=$HUB ;;
*) HUB_ADDR=$HUB:9443 ;;
esac

# --- 3. the token: stdin, memory, a file ---------------------------------------------
TOK=$(mktemp -d /run/ctrlz-install.XXXXXX) || die 'cannot make a directory on /run'
WORK=$(mktemp -d /var/tmp/ctrlz-install.XXXXXX) || die 'cannot make a directory on /var/tmp'
TOKEN=
IFS= read -r TOKEN || true
case $TOKEN in '' | *[!A-Za-z0-9_-]*) die 'the token on stdin is empty or not a token' ;; esac
[ "${#TOKEN}" -le 256 ] || die 'the token on stdin is too long'
printf '%s' "$TOKEN" >"$TOK/token"
printf 'Authorization: Bearer %s\n' "$TOKEN" >"$TOK/token.hdr"
TOKEN=
unset TOKEN

# fetch PATH OUT MAXBYTES [auth]: under the hub's key pin, never anywhere else. -k
# skips only the chain, which no public root signs; the pin is the authentication.
# The token, when sent, is a header read from a file.
#
# Two kinds of failure are waited out, because a bundle is dozens of requests from one
# address (5.1; p4n-W5c-r4-1, and the first real install, 2026-11-29):
#  - curl --retry repeats a timeout and 408, 429, 500, 502, 503 and 504: the hub limits
#    /install to 60 requests a minute per /24, so a 429 in the middle of a good install
#    is expected. 5 tries 15 s apart cover one window.
#  - --retry does not repeat a connection that was cut. The hub door admits 10 new
#    connections a second from a source that is not yet a node and closes the rest
#    before TLS, which curl reports as exit 35 (SSL_ERROR_SYSCALL), 52, 55 or 56, or as
#    7 when the door is full. fetch repeats those, FETCH_TRIES attempts in all, with a
#    pause of 1 s, then 2 s, then 3 s: the door refills 10 a second, so one second is
#    enough, and the bound keeps a hub that is really down from holding the install.
# A pin mismatch (90), a bad certificate (60), a 404 (22) or a file over its size (63) are
# real answers and are never repeated. Every request also waits FETCH_PACE first, so a
# healthy install stays under the door's rate instead of leaning on the retry.
FETCH_PACE=0.2
FETCH_TRIES=8

curl_once() {
	if [ "${4:-}" = auth ]; then
		curl --fail --silent --show-error --insecure --pinnedpubkey "$PIN" --proto '=https' --tlsv1.3 \
			--connect-timeout 15 --max-time 600 --retry 5 --retry-delay 15 --max-filesize "$3" -H "@$TOK/token.hdr" \
			--output "$2" "https://$HUB_ADDR$1"
	else
		curl --fail --silent --show-error --insecure --pinnedpubkey "$PIN" --proto '=https' --tlsv1.3 \
			--connect-timeout 15 --max-time 600 --retry 5 --retry-delay 15 --max-filesize "$3" \
			--output "$2" "https://$HUB_ADDR$1"
	fi
}

fetch() {
	_n=1
	while :; do
		sleep "$FETCH_PACE"
		_rc=0
		curl_once "$@" || _rc=$?
		[ "$_rc" -ne 0 ] || return 0
		case $_rc in
		7 | 18 | 35 | 52 | 55 | 56) ;;
		*) die "fetching $1 failed (curl exit $_rc)" ;;
		esac
		[ "$_n" -lt "$FETCH_TRIES" ] || die "fetching $1 failed (curl exit $_rc after $_n tries)"
		if [ "$_n" -lt 3 ]; then sleep "$_n"; else sleep 3; fi
		_n=$((_n + 1))
	done
}

# --- 4. the root, before anything else ------------------------------------------------
fetch /install/root.json "$WORK/root.json" 1048576
printf '%s  %s\n' "$ROOT_SHA" "$WORK/root.json" | sha256sum -c --status - || die 'root.json does not match --root; nothing was installed'

# --- 5. the node CA and the verifier -----------------------------------------------------
fetch /install/node_ca.pem "$WORK/node_ca.pem" 65536
head -c 27 "$WORK/node_ca.pem" | grep -q -- '-----BEGIN CERTIFICATE-----' || die 'node_ca.pem is not a certificate'

fetch /install/ctrlz-verify "$WORK/ctrlz-verify" 134217728
printf '%s  %s\n' "$VERIFY_SHA256" "$WORK/ctrlz-verify" | sha256sum -c --status - || die 'ctrlz-verify does not match the hash in this script; nothing was installed'
chmod 0700 "$WORK/ctrlz-verify"
# The hash is right, so this program may judge the addresses: before the token goes to
# the hub and before anything is installed.
check_addrs "$WORK/ctrlz-verify"

# --- 6. the bundle, verified before it is read any further ---------------------------
STAGE=$WORK/stage
mkdir -p "$STAGE"
fetch "/install/bundle/$BUNDLE_VERSION/manifest.json" "$STAGE/manifest.json" 4194304 auth

# The highest version installed before, if any: an older bundle is a rollback.
INSTALLED=0
if [ -r /etc/ctrlz/versions/node ]; then
	IFS= read -r INSTALLED </etc/ctrlz/versions/node || true
	case $INSTALLED in '' | *[!0-9]*) die '/etc/ctrlz/versions/node is not a version' ;; esac
fi

VERIFY_ARGS="--root $WORK/root.json --manifest $STAGE/manifest.json --installed $INSTALLED --version $BUNDLE_VERSION"
# shellcheck disable=SC2086
"$WORK/ctrlz-verify" sizes $VERIFY_ARGS >"$WORK/files.txt" || die 'the bundle manifest did not verify; nothing was installed'

# Each line is "SIZE PATH" from the verified manifest. The signed size is the bound of
# the download, so a hub under the pin cannot make this script write more than the
# listed bytes of a file (ctrlz-verify refuses a manifest whose sizes add up to over
# 2 GiB, so the whole bundle is bounded too); ctrlz-verify check compares hashes.
while IFS=' ' read -r sz p; do
	# ctrlz-verify already ran manifest.CheckPath on these; the script does not
	# take its word for a name that becomes a path or a size that becomes a limit.
	case $sz in '' | *[!0-9]*) die 'the manifest lists a bad size' ;; esac
	[ "${#sz}" -le 10 ] || die 'the manifest lists a bad size'
	# curl reads 0 as no limit; an empty file gets the smallest real one.
	[ "$sz" != 0 ] || sz=1
	case $p in '' | /* | *..* | *\\* | *:*) die 'the manifest names an unsafe path' ;; esac
	mkdir -p "$STAGE/$(dirname "$p")"
	fetch "/install/bundle/$BUNDLE_VERSION/$p" "$STAGE/$p" "$sz" auth </dev/null
done <"$WORK/files.txt"

# shellcheck disable=SC2086
"$WORK/ctrlz-verify" check $VERIFY_ARGS --dir "$STAGE" || die 'the bundle did not verify; nothing was installed'
# The verifier the bundle will install is the verifier that was checked here.
printf '%s  %s\n' "$VERIFY_SHA256" "$STAGE/bin/ctrlz-verify" | sha256sum -c --status - || die 'the ctrlz-verify in the bundle is not the one checked; nothing was installed'

# --- 7. install, only now -------------------------------------------------------------
set -- --stage "$STAGE" --version "$BUNDLE_VERSION" --hub "$HUB" --pin "$PIN" \
	--root-json "$WORK/root.json" --node-ca "$WORK/node_ca.pem" --enroll-token-file "$TOK/token" \
	--dns-bind-ip "$DNS_BIND" --dns-advertised-ip "${DNS_ADV:-$DNS_BIND}" \
	--proxy-bind-ip "$PROXY_BIND" --proxy-advertised-ip "${PROXY_ADV:-$PROXY_BIND}"
[ -z "$FREE_BIND" ] || set -- "$@" --free-bind-ip "$FREE_BIND" --free-advertised-ip "$FREE_ADV"
[ -z "$FREE_OUT" ] || set -- "$@" --free-outgoing-ip "$FREE_OUT"
[ -z "$PANEL_ADDRS" ] || set -- "$@" --panel-addrs "$PANEL_ADDRS"
_rc=0
sh "$STAGE/packaging/install/apply.sh" install "$@" || _rc=$?
# A failed install turns nothing off: the host is as it was, or apply.sh restored it.
[ "$_rc" -eq 0 ] || exit "$_rc"

# --- 8. the host's own downloads --------------------------------------------------------
# Only after a good install. Every one that fails is named, and the node stays installed.
stop_host_downloads /lib/systemd/system /usr/lib/systemd/system /etc/systemd/system
