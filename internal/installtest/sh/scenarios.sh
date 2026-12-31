#!/bin/sh
# Install test scenarios (p4-nodes 11.5, 11.2 N7 and N11), run inside a clean
# ubuntu:24.04 container with no network. Usage: scenarios.sh NAME
#
# systemctl, sysctl, modprobe, journalctl, curl and apt-get are stubs (the
# container has no systemd and no network); the bundle is a fake one with dummy
# .deb files built here with dpkg-deb. Everything else is real: node.sh, apply.sh,
# ctrlz-verify (the real binary), the bundle builder, dpkg, useradd and friends.
# /work is the read-only mount from internal/installtest.
set -u
W=/work
SCEN=${1:-}
PIN='sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
TOKEN='tkn_Q3f9Z0-TestTokenValue_8c2e41aa77'

fail() {
	echo "FAIL $SCEN: $*" >&2
	exit 1
}
eq() { [ "$1" = "$2" ] || fail "$3: got '$1', want '$2'"; }
nothing_installed() {
	getent passwd ctrlz-agent >/dev/null && fail "$1: the user ctrlz-agent exists"
	getent group ctrlz >/dev/null && fail "$1: the group ctrlz exists"
	[ -e /etc/ctrlz ] && fail "$1: /etc/ctrlz exists"
	[ -e /var/lib/ctrlz ] && fail "$1: /var/lib/ctrlz exists"
	[ -e /usr/local/bin/ctrlz-node ] && fail "$1: the binary is installed"
	[ -e /var/log/stub/apt.log ] && fail "$1: apt-get ran"
	grep -q 'start\|enable' /var/log/stub/calls.log 2>/dev/null && fail "$1: systemctl was asked to enable or start"
	return 0
}
no_leak() {
	[ ! -e /var/log/stub/LEAK ] || fail "$1: $(cat /var/log/stub/LEAK)"
}

# --- the host and the hub --------------------------------------------------------

setup_host() {
	for n in systemctl sysctl modprobe journalctl; do
		cp "$W/sh/stub.sh" "/usr/local/bin/$n"
		chmod 0755 "/usr/local/bin/$n"
	done
	cp "$W/sh/stub-curl.sh" /usr/local/bin/curl
	cp "$W/sh/stub-apt-get.sh" /usr/local/bin/apt-get
	chmod 0755 /usr/local/bin/curl /usr/local/bin/apt-get
	mkdir -p /stubcfg /var/log/stub
	# The ubuntu container image ships its own policy-rc.d (exit 101); a real host has none.
	# Without this the scenarios could not tell the install's policy-rc.d from the image's.
	rm -f /usr/sbin/policy-rc.d
	printf '%s' "$PIN" >/stubcfg/pin
	printf '%s' "$TOKEN" >/stubcfg/token
	printf 'Authorization: Bearer %s\n' "$TOKEN" >/stubcfg/token.hdr
}

mkdeb() { # name version [extra control fields, \n separated]
	# A name of its own: callers hold other directories in short ones.
	deb_dir=/tmp/debbuild/$1
	rm -rf "$deb_dir"
	mkdir -p "$deb_dir/DEBIAN" "$deb_dir/usr/share/ctrlz-test"
	{
		printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: test <test@example.invalid>\n' "$1" "$2"
		[ -z "${3:-}" ] || printf '%b\n' "$3"
		printf 'Description: stand-in for the install test\n'
	} >"$deb_dir/DEBIAN/control"
	echo "$1" >"$deb_dir/usr/share/ctrlz-test/$1"
	# The bundle build refuses a dns-root-data without the DS of tag 38696 (p6-ops 15), so the
	# stand-in carries the two anchors of the real package's root.ds.
	if [ "$1" = dns-root-data ]; then
		mkdir -p "$deb_dir/usr/share/dns"
		printf '. IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n. IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16\n' >"$deb_dir/usr/share/dns/root.ds"
	fi
	dpkg-deb --root-owner-group --build "$deb_dir" "/tmp/debs/$1_$2_all.deb" >/dev/null || fail "dpkg-deb $1"
}

# mkhub VERSION [VERIFY_BIN] [UNBOUND_VERSION] [good|one|online]: a signed bundle of
# fake packages and a fake node binary, laid out as the hub serves it.
mkhub() {
	v=$1
	vb=${2:-$W/bin/verify-lab}
	uv=${3:-1.19.2-1ubuntu3.1}
	sign=${4:-good}
	rm -rf /tmp/debs /tmp/debbuild
	mkdir -p /tmp/debs /hub/install/bundle
	# The builder refuses an output directory that exists: a scenario that stages the same version
	# twice (a retry after a rollback) must start from nothing.
	rm -rf "/hub/install/bundle/$v"
	mkdeb unbound "$uv"
	mkdeb dns-root-data 2023010101
	# Like the real package: it provides and conflicts with time-daemon, as does systemd-timesyncd.
	mkdeb chrony 4.5-1ubuntu4 'Provides: time-daemon
Conflicts: time-daemon'
	mkdeb nftables 1.0.9-1
	mkdeb polkitd 124-2
	# EXTRA_DEBS, when set, is a function that adds packages to the bundle or replaces some.
	[ -z "${EXTRA_DEBS:-}" ] || "$EXTRA_DEBS"
	printf '#!/bin/sh\necho node-%s\n' "$v" >"/tmp/fake-node-$v"
	# NODE_REFUSES, when set, is what this build prints for check-policy before it exits 3.
	[ -z "${NODE_REFUSES:-}" ] || printf '#!/bin/sh\nif [ "$1" = check-policy ]; then echo "%s"; exit 3; fi\necho node-%s\n' "$NODE_REFUSES" "$v" >"/tmp/fake-node-$v"
	"$W/bin/bundle-lab" build --out "/hub/install/bundle/$v" --version "$v" --min-version 1 --created 1 --expires 4102444800 \
		--packaging "$W/packaging" --node-bin "/tmp/fake-node-$v" --verify-bin "$vb" --debs /tmp/debs >/dev/null || fail 'bundle build'
	case $sign in
	good) seeds='root-1 root-2' ;;
	one) seeds='root-1' ;;
	online) seeds='policy catalog' ;;
	*) fail "mkhub: sign $sign" ;;
	esac
	a=
	for s in $seeds; do a="$a --seed $W/lab/$s.seed"; done
	# shellcheck disable=SC2086
	"$W/bin/bundle-lab" sign-lab --dir "/hub/install/bundle/$v" $a || fail 'sign'
	cp "$W/lab/root.json" /hub/install/root.json
	printf -- '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n' >/hub/install/node_ca.pem
	cp "$vb" /hub/install/ctrlz-verify
	cp "/hub/install/bundle/$v/packaging/install/node.sh" /tmp/ctrlz-node.sh
	ROOTSHA=$(sha256sum /hub/install/root.json | cut -d' ' -f1)
}

run_install() {
	printf %s "$TOKEN" | sh /tmp/ctrlz-node.sh --hub hub.example --pin "$PIN" --token-stdin --root "$ROOTSHA" \
		--dns-bind-ip 10.0.0.5 --dns-advertised-ip 203.0.113.5 --proxy-bind-ip 10.0.0.6 --proxy-advertised-ip 203.0.113.6 "$@"
}

# The sampler looks at every process's command line and environment, every 20 ms,
# for the token: the install test's "no ps output sampled through the install" (N7).
start_sampler() {
	: >/var/log/stub/sampler.hits
	(
		while [ ! -e /tmp/sampler.stop ]; do
			if grep -aqF -f /stubcfg/token /proc/[0-9]*/cmdline /proc/[0-9]*/environ 2>/dev/null; then
				echo hit >>/var/log/stub/sampler.hits
			fi
			sleep 0.02
		done
	) &
	SAMPLER=$!
}
stop_sampler() {
	: >/tmp/sampler.stop
	wait "$SAMPLER" 2>/dev/null
	rm -f /tmp/sampler.stop
	[ ! -s /var/log/stub/sampler.hits ] || fail 'the token was in the command line or environment of a process'
}

mode_of() { stat -c '%a' "$1"; }
own_of() { stat -c '%U:%G' "$1"; }

# --- N11 and the layout, checked on the installed host ----------------------------------

check_layout() {
	grp=$(getent group ctrlz | cut -d: -f4 | tr ',' '\n' | sort | tr '\n' ' ')
	eq "$grp" 'ctrlz-agent ctrlz-dns ' 'members of group ctrlz'
	for u in ctrlz-proxy ctrlz-unbound ctrlz-unbound-free; do
		id -nG "$u" | tr ' ' '\n' | grep -qx ctrlz && fail "$u is in group ctrlz"
		eq "$(id -gn "$u")" "$u" "primary group of $u"
	done
	eq "$(id -gn ctrlz-agent)" ctrlz-agent 'primary group of ctrlz-agent'
	eq "$(id -gn ctrlz-dns)" ctrlz-dns 'primary group of ctrlz-dns'

	# The installed unit and polkit files are the verified bundle's, byte for byte.
	while read -r src dest mode; do
		case $src in '' | '#'*) continue ;; esac
		[ "$src" = chrony/chrony.conf ] && continue
		cmp -s "$W/packaging/$src" "$dest" || fail "$dest differs from packaging/$src"
		eq "$(mode_of "$dest")" "$(echo "$mode" | sed 's/^0//')" "mode of $dest"
		eq "$(own_of "$dest")" root:root "owner of $dest"
	done <"$W/packaging/files.conf"
	cmp -s "$W/packaging/chrony/chrony.conf" /etc/chrony/chrony.conf || fail 'chrony.conf is not the fixed one'

	# What the agent may do (N11): the polkit rule has one grant, manage-units, for
	# exactly four units and three verbs; the agent unit writes to exactly three paths.
	rule=/etc/polkit-1/rules.d/50-ctrlz-agent.rules
	eq "$(grep -c 'action\.id ===' "$rule")" 1 'actions in the polkit rule'
	grep -q 'org.freedesktop.systemd1.manage-units' "$rule" || fail 'polkit: no manage-units'
	eq "$(grep -c 'polkit.Result.YES' "$rule")" 1 'grants in the polkit rule'
	units=$(grep -A6 'var units' "$rule" | grep -o '"[a-z@.-]*service"' | tr -d '"' | sort | tr '\n' ' ')
	eq "$units" 'chrony.service ctrlz-dns.service ctrlz-unbound-free.service ctrlz-unbound.service ctrlz-xray@a.service ctrlz-xray@b.service ' 'polkit units'
	eq "$(grep '^ReadWritePaths=' /etc/systemd/system/ctrlz-agent.service)" 'ReadWritePaths=/var/lib/ctrlz /etc/ctrlz/unbound /etc/ctrlz/chrony /etc/ctrlz/xray' 'agent writable paths'
	eq "$(grep -c '^LimitCORE=0$' /etc/systemd/system/ctrlz-dns.service /etc/systemd/system/ctrlz-agent.service /etc/systemd/system/ctrlz-proxy.service /etc/systemd/system/ctrlz-unbound.service /etc/systemd/system/ctrlz-unbound-free.service /etc/systemd/system/ctrlz-block.service /etc/systemd/system/ctrlz-xrayctl.service /etc/systemd/system/ctrlz-xray@.service | grep -c ':1$')" 8 'units with LimitCORE=0'
	grep -q '^Storage=none$' /etc/systemd/coredump.conf.d/ctrlz.conf || fail 'coredump Storage'
	grep -q '^ProcessSizeMax=0$' /etc/systemd/coredump.conf.d/ctrlz.conf || fail 'coredump ProcessSizeMax'
	grep -q '^CPUQuota=[0-9]*%$' /etc/systemd/system/ctrlz-unbound-free.service.d/10-limits.conf || fail 'free unbound CPUQuota drop-in'

	# ctrlz-dns: a ceiling in the unit, and the collector's soft limit below it from this host's
	# memory (60%), in the drop-in apply.sh writes.
	grep -qx 'MemoryMax=75%' /etc/systemd/system/ctrlz-dns.service || fail 'ctrlz-dns has no memory ceiling'
	kb=$(sed -n 's/^MemTotal:[[:space:]]*\([0-9][0-9]*\) kB$/\1/p' /proc/meminfo)
	drop=/etc/systemd/system/ctrlz-dns.service.d/10-limits.conf
	eq "$(cat "$drop")" "$(printf '[Service]\nEnvironment=GOMEMLIMIT=%sMiB' "$((kb * 60 / 100 / 1024))")" 'the GOMEMLIMIT drop-in of ctrlz-dns'
	eq "$(mode_of "$drop")" 644 'mode of the GOMEMLIMIT drop-in'
	# Every Go service keeps a crash's goroutines out of the journal; those that see clients
	# drop standard error altogether and are never swapped.
	for u in agent dns proxy block upgrade; do
		grep -qx 'Environment=GOTRACEBACK=none' "/etc/systemd/system/ctrlz-$u.service" || fail "ctrlz-$u prints tracebacks"
	done
	for u in agent dns proxy block; do
		for l in StandardError=null StandardOutput=journal MemorySwapMax=0; do
			grep -qx "$l" "/etc/systemd/system/ctrlz-$u.service" || fail "ctrlz-$u lacks $l"
		done
	done
	# The two Unbounds hold queried names, so they are never swapped either.
	for u in unbound unbound-free; do
		grep -qx 'MemorySwapMax=0' "/etc/systemd/system/ctrlz-$u.service" || fail "ctrlz-$u lacks MemorySwapMax=0"
	done

	# Directories: owner, group, mode and setgid exactly as dirs.conf says.
	while read -r p o g m; do
		case $p in '' | '#'*) continue ;; esac
		eq "$(own_of "$p")" "$o:$g" "owner of $p"
		eq "$(mode_of "$p")" "$(echo "$m" | sed 's/^0//')" "mode of $p"
	done <"$W/packaging/dirs.conf"

	eq "$(own_of /usr/local/bin/ctrlz-node)" root:root 'owner of ctrlz-node'
	eq "$(mode_of /usr/local/bin/ctrlz-node)" 755 'mode of ctrlz-node'
	eq "$(own_of /usr/local/sbin/ctrlz-verify)" root:root 'owner of ctrlz-verify'
	[ -e /usr/local/bin/ctrlz-verify ] && fail 'ctrlz-verify is in the agent-reachable bin dir'

	# Packages came from the bundle, with apt's sources off, and nothing else ran.
	eq "$(grep -cvE 'install|^apt-get check ' /var/log/stub/apt.log)" 0 'apt-get is only asked to install, or to check'
	grep -q 'Dir::Etc::sourcelist=/dev/null' /var/log/stub/apt.log || fail 'apt: sourcelist not disabled'
	grep -q 'Dir::Etc::sourceparts=/dev/null' /var/log/stub/apt.log || fail 'apt: sourceparts not disabled'
	# Real apt refuses --no-download together with local .deb files (p4n-W5c-r5-1).
	grep -q -- '--no-download' /var/log/stub/apt.log && fail 'apt: --no-download is refused by real apt with local files'
	grep -qE '(^| )(update|upgrade|dist-upgrade|download)( |$)' /var/log/stub/apt.log && fail 'apt: an index or download command ran'
	for p in unbound dns-root-data chrony nftables polkitd; do
		eq "$(dpkg-query -W -f='${db:Status-Status}' "$p")" installed "package $p"
	done
	grep -q 'mask unbound.service' /var/log/stub/calls.log || fail 'the distribution unbound is not masked'

	# The Unbound units are the agent's to start: not enabled by the install.
	grep -E '^systemctl enable' /var/log/stub/calls.log | grep -q 'ctrlz-unbound' && fail 'an Unbound unit was enabled'
	grep -E '^systemctl (start|restart)' /var/log/stub/calls.log | grep -q 'ctrlz-unbound' && fail 'an Unbound unit was started by the install'
	return 0
}

check_agent_files() {
	eq "$(cat /etc/ctrlz/agent.conf)" '# Written by the install (p4-nodes 4.2); read by the agent and by dns.
hub=hub.example
dns_bind_ip=10.0.0.5
dns_advertised_ip=203.0.113.5
proxy_bind_ip=10.0.0.6
proxy_advertised_ip=203.0.113.6' 'agent.conf'
	K=/var/lib/ctrlz/keys
	for f in root.json node_ca.pem hub.pin enroll.token; do
		eq "$(own_of $K/$f)" ctrlz-agent:ctrlz "owner of keys/$f"
		eq "$(mode_of $K/$f)" 600 "mode of keys/$f"
	done
	cmp -s "$K/root.json" /hub/install/root.json || fail 'keys/root.json'
	cmp -s /etc/ctrlz/root.json /hub/install/root.json || fail '/etc/ctrlz/root.json'
	eq "$(own_of /etc/ctrlz/root.json)" root:root 'owner of the root-owned root.json'
	eq "$(cat $K/hub.pin)" "$PIN" 'keys/hub.pin'
	eq "$(cat $K/enroll.token)" "$TOKEN" 'keys/enroll.token'
	[ ! -e $K/node.key ] && [ ! -e $K/node.crt ] || fail 'a node key or certificate exists before enrolment'
}

# The token is on disk in one place: the agent's keys/enroll.token, which Enroll
# consumes. Nowhere else on the host, and no log.
check_token_only_in_keys() {
	hits=$(grep -rlaF -f /stubcfg/token /etc /var /run /root /tmp /home /opt /usr/local /srv 2>/dev/null | grep -v '^/var/log/stub/' | sort | tr '\n' ' ')
	eq "$hits" '/var/lib/ctrlz/keys/enroll.token ' 'files holding the token'
	grep -raF -f /stubcfg/token /var/log/stub 2>/dev/null && fail 'the token is in a stub log'
	ls /run/ctrlz-install.* /var/tmp/ctrlz-install.* >/dev/null 2>&1 && fail 'the installer left its working directories'
	return 0
}

# --- scenarios ------------------------------------------------------------------------

# check_unbound_conf_reset: the files the agent rendered for the Unbound units are gone
# and the units were stopped before the agent was restarted, so the agent renders them
# afresh from its own binary and agent.conf (p4n-MC-r1-6). Every other file of the
# directory stays.
check_unbound_conf_reset() {
	for f in identified.conf free.conf; do
		[ ! -e "/etc/ctrlz/unbound/$f" ] || fail "$1: /etc/ctrlz/unbound/$f was kept; the agent would refuse it as a changed pinned setting"
	done
	[ -e /etc/ctrlz/unbound/keep.me ] || fail "$1: a file that is not a rendered config was removed"
	s=$(grep -n '^systemctl stop ctrlz-unbound.service ctrlz-unbound-free.service' /var/log/stub/calls.log | head -1 | cut -d: -f1)
	a=$(grep -n '^systemctl restart ctrlz-agent' /var/log/stub/calls.log | head -1 | cut -d: -f1)
	[ -n "$s" ] && [ -n "$a" ] && [ "$s" -lt "$a" ] || fail "$1: the Unbound units were not stopped before the agent was restarted"
}

sc_happy() {
	setup_host
	mkhub 3
	start_sampler
	run_install >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'install exited non-zero'
	}
	stop_sampler
	no_leak install
	check_layout
	check_agent_files
	check_token_only_in_keys
	check_download_bounds 3
	eq "$(cat /etc/ctrlz/versions/node)" 3 'installed version'
	eq "$(cat /etc/ctrlz/versions/node.running)" 3 'running version'
	grep -q -- '--pinnedpubkey' /var/log/stub/curl.args || fail 'no pin'
	# The order of fetches: root.json first, then the CA, the verifier, the bundle.
	eq "$(sed -n 1,3p /var/log/stub/fetch.log | tr '\n' ' ')" '/install/root.json /install/node_ca.pem /install/ctrlz-verify ' 'first fetches'
	eq "$(sed -n 4p /var/log/stub/fetch.log)" /install/bundle/3/manifest.json 'fourth fetch'
	grep -E '^systemctl enable' /var/log/stub/calls.log | grep -q 'ctrlz-agent.service ctrlz-dns.service ctrlz-proxy.service ctrlz-block.service ctrlz-xrayctl.service chrony.service' || fail 'units not enabled'
	grep -qE '^systemctl restart ctrlz-agent.service ctrlz-dns.service ctrlz-proxy.service ctrlz-block.service ctrlz-xrayctl.service' /var/log/stub/calls.log || fail 'units not started'
	grep -qE '^systemctl stop ctrlz-xray@a.service ctrlz-xray@b.service ctrlz-xrayctl.service ctrlz-block.service ctrlz-agent.service ctrlz-dns.service ctrlz-proxy.service' /var/log/stub/calls.log || fail 'the units that run as the agent were not stopped first'
	# The packages go in first (a failure there leaves the node running); then the stop,
	# before anything of the agent's tree is touched and before any enable or restart:
	# the first systemctl call that is not about the distribution's own units.
	eq "$(grep -v -e '^systemctl mask ' -e '^systemctl disable ' -e '^systemctl is-active ' /var/log/stub/calls.log | sed -n 1p)" 'systemctl stop ctrlz-xray@a.service ctrlz-xray@b.service ctrlz-xrayctl.service ctrlz-block.service ctrlz-agent.service ctrlz-dns.service ctrlz-proxy.service' 'first systemctl call that changes the node'

	# A second run of the same bundle (a repair) leaves the same state and the same groups.
	: >/var/log/stub/apt.log
	: >/var/log/stub/calls.log
	rm -f /var/log/stub/fetch.log
	# An earlier run's rendered configs: a new --free-outgoing-ip or template must not
	# leave them behind for the agent to refuse (p4n-MC-r1-6).
	printf 'old\n' >/etc/ctrlz/unbound/identified.conf
	printf 'old\n' >/etc/ctrlz/unbound/free.conf
	printf 'x\n' >/etc/ctrlz/unbound/keep.me
	run_install >/tmp/out2 2>&1 || {
		cat /tmp/out2
		fail 'second install exited non-zero'
	}
	no_leak 'second install'
	# The repair replaced the identity files and the binary, so the running units must be restarted.
	grep -qE "^systemctl restart ctrlz-agent.service ctrlz-dns.service ctrlz-proxy.service ctrlz-block.service ctrlz-xrayctl.service" /var/log/stub/calls.log || fail "a repeat install did not restart the units"
	check_unbound_conf_reset 'a repeat install'
	check_layout
	check_agent_files
	echo "PASS $SCEN"
}

sc_os_release() {
	setup_host
	mkhub 3
	for rel in 'ID=ubuntu
VERSION_ID="22.04"' 'ID=ubuntu
VERSION_ID="26.04"' 'ID=debian
VERSION_ID="12"' 'ID=ubuntu
VERSION_ID="24.10"' 'ID=ubuntu-core
VERSION_ID="24.04"' ''; do
		printf '%s\n' "$rel" >/etc/os-release
		before=$(find /etc /var/lib /usr/local /run /root /home /opt /srv -xdev 2>/dev/null | sort | sha256sum)
		rm -f /var/log/stub/fetch.log /var/log/stub/curl.args
		if run_install >/tmp/out 2>&1; then fail "install ran on: $rel"; fi
		grep -q 'not Ubuntu 24.04' /tmp/out || fail "no refusal message for: $rel"
		after=$(find /etc /var/lib /usr/local /run /root /home /opt /srv -xdev 2>/dev/null | sort | sha256sum)
		eq "$after" "$before" "the host changed for: $rel"
		[ ! -e /var/log/stub/curl.args ] || fail "curl was called on: $rel"
		nothing_installed "os-release $rel"
	done
	echo "PASS $SCEN"
}

sc_wrong_root() {
	setup_host
	mkhub 3
	ROOTSHA=$(printf x | sha256sum | cut -d' ' -f1)
	if run_install >/tmp/out 2>&1; then fail 'install ran with a wrong --root'; fi
	grep -q 'root.json does not match' /tmp/out || fail 'no message'
	eq "$(cat /var/log/stub/fetch.log | tr '\n' ' ')" '/install/root.json ' 'nothing is fetched after a wrong root'
	nothing_installed 'wrong root'
	no_leak 'wrong root'
	echo "PASS $SCEN"
}

sc_wrong_verify() {
	setup_host
	mkhub 3
	# A verifier that is not the one the script was stamped with. It would leave a
	# marker if it ran; the script must refuse it by its hash first.
	printf '#!/bin/sh\ntouch /tmp/VERIFIER-RAN\nexit 0\n' >/hub/install/ctrlz-verify
	if run_install >/tmp/out 2>&1; then fail 'install ran with a wrong ctrlz-verify'; fi
	grep -q 'ctrlz-verify does not match' /tmp/out || fail 'no message'
	[ ! -e /tmp/VERIFIER-RAN ] || fail 'the tampered verifier ran'
	eq "$(tr '\n' ' ' </var/log/stub/fetch.log)" '/install/root.json /install/node_ca.pem /install/ctrlz-verify ' 'fetches'
	nothing_installed 'wrong verifier'
	echo "PASS $SCEN"
}

sc_wrong_script() {
	# node.sh not stamped by the release job (placeholder left in): refused at once.
	setup_host
	mkhub 3
	cp "$W/packaging/install/node.sh" /tmp/ctrlz-node.sh
	if run_install >/tmp/out 2>&1; then fail 'an unstamped script ran'; fi
	grep -q 'not stamped' /tmp/out || fail 'no message'
	[ ! -e /var/log/stub/curl.args ] || fail 'curl ran'
	nothing_installed 'unstamped'
	echo "PASS $SCEN"
}

sc_outside_grant() {
	setup_host
	mkhub 3 "$W/bin/verify-lab" 1.19.2-1ubuntu3.1 online
	if run_install >/tmp/out 2>&1; then fail 'a manifest signed by the online keys installed'; fi
	grep -q 'did not verify' /tmp/out || fail 'no message'
	eq "$(tail -n +4 /var/log/stub/fetch.log | tr '\n' ' ')" '/install/bundle/3/manifest.json ' 'nothing of the bundle but its manifest is fetched'
	nothing_installed 'outside the bundle grant'
	echo "PASS $SCEN"
}

sc_one_signature() {
	setup_host
	mkhub 3 "$W/bin/verify-lab" 1.19.2-1ubuntu3.1 one
	if run_install >/tmp/out 2>&1; then fail 'a manifest with one of two signatures installed'; fi
	nothing_installed 'one signature'
	echo "PASS $SCEN"
}

sc_file_tampered() {
	setup_host
	mkhub 3
	f=/hub/install/bundle/3/debs/unbound_1.19.2-1ubuntu3.1_all.deb
	size=$(stat -c %s "$f")
	# Same size, other bytes: only the hash can tell.
	head -c "$size" /dev/zero | tr '\0' 'A' >"$f"
	if run_install >/tmp/out 2>&1; then fail 'a bundle with a tampered file installed'; fi
	grep -q 'did not verify' /tmp/out || fail 'no message'
	nothing_installed 'tampered file'
	echo "PASS $SCEN"
}

sc_file_not_listed() {
	# The verifier itself, on a directory with a file that the manifest does not
	# list (a path the script would never fetch, so this is the check that holds if
	# anything else ever puts one there), and with a symlink.
	setup_host
	mkhub 3
	cp -r /hub/install/bundle/3 /tmp/stage
	"$W/bin/verify-lab" check --root /hub/install/root.json --manifest /tmp/stage/manifest.json --dir /tmp/stage --version 3 || fail 'a good bundle failed'
	echo x >/tmp/stage/debs/evil.deb
	"$W/bin/verify-lab" check --root /hub/install/root.json --manifest /tmp/stage/manifest.json --dir /tmp/stage >/tmp/out 2>&1
	eq "$?" 13 'exit code for a file not in the index'
	grep -q 'file-not-listed' /tmp/out || fail 'message does not name the check'
	grep -q evil /tmp/out && fail 'message echoes the file name'
	rm /tmp/stage/debs/evil.deb
	rm /tmp/stage/bin/ctrlz-node
	ln -s /etc/passwd /tmp/stage/bin/ctrlz-node
	"$W/bin/verify-lab" check --root /hub/install/root.json --manifest /tmp/stage/manifest.json --dir /tmp/stage >/tmp/out 2>&1
	eq "$?" 13 'exit code for a symlink'
	grep -q 'file-not-regular' /tmp/out || fail 'a symlink was not refused as not regular'
	echo "PASS $SCEN"
}

sc_lab_root_in_production() {
	# A production-built ctrlz-verify (no ctrlz_lab tag) must refuse the lab root,
	# although the bundle is validly signed by it: the install is refused before any
	# file of the bundle is fetched.
	setup_host
	mkhub 3 "$W/bin/verify-prod"
	if run_install >/tmp/out 2>&1; then fail 'a production verifier accepted the lab root'; fi
	grep -q 'did not verify' /tmp/out || fail 'no message'
	"$W/bin/verify-prod" list --root /hub/install/root.json --manifest /hub/install/bundle/3/manifest.json >/tmp/out2 2>&1
	eq "$?" 10 'exit code for a lab root'
	grep -q 'root-lab-key' /tmp/out2 || fail 'message does not name the check'
	eq "$(tail -n +4 /var/log/stub/fetch.log | tr '\n' ' ')" '/install/bundle/3/manifest.json ' 'no bundle file fetched'
	nothing_installed 'lab root in production'
	echo "PASS $SCEN"
}

sc_old_unbound() {
	setup_host
	mkhub 3 "$W/bin/verify-lab" 1.18.0-1
	if run_install >/tmp/out 2>&1; then fail 'an Unbound under the version floor installed'; fi
	grep -q 'under the version floor' /tmp/out || fail 'no message'
	grep -qE '^systemctl (start|restart|enable)' /var/log/stub/calls.log 2>/dev/null && fail 'a unit was enabled or started'
	[ ! -e /etc/ctrlz/versions/node ] || fail 'the version was recorded'
	echo "PASS $SCEN"
}

sc_group_drift() {
	# Someone is already in group ctrlz: the install must not pass over it (N11's
	# install test lists group ctrlz: only ctrlz-dns and ctrlz-agent).
	setup_host
	mkhub 3
	groupadd --system ctrlz
	useradd --system -M -s /usr/sbin/nologin -g nogroup -G ctrlz intruder
	if run_install >/tmp/out 2>&1; then fail 'the install passed with an extra member in group ctrlz'; fi
	grep -q "group ctrlz has members" /tmp/out || fail 'no message'
	grep -qE '^systemctl (start|restart)' /var/log/stub/calls.log 2>/dev/null && fail 'a unit was started'
	echo "PASS $SCEN"
}

sc_token_arguments() {
	setup_host
	mkhub 3
	if printf %s "$TOKEN" | sh /tmp/ctrlz-node.sh --hub hub.example --pin "$PIN" --token "$TOKEN" --root "$ROOTSHA" >/tmp/out 2>&1; then fail 'a --token argument was accepted'; fi
	grep -q "$TOKEN" /tmp/out && fail 'the token was echoed'
	if sh /tmp/ctrlz-node.sh --hub hub.example --pin "$PIN" --token-stdin --root "$ROOTSHA" --dns-bind-ip 10.0.0.5 --proxy-bind-ip 10.0.0.6 </dev/null >/tmp/out 2>&1; then fail 'an empty stdin was accepted'; fi
	printf 'bad token with spaces\n' | sh /tmp/ctrlz-node.sh --hub hub.example --pin "$PIN" --token-stdin --root "$ROOTSHA" --dns-bind-ip 10.0.0.5 --proxy-bind-ip 10.0.0.6 >/tmp/out 2>&1 && fail 'a malformed token was accepted'
	[ ! -e /var/log/stub/curl.args ] || fail 'curl ran'
	nothing_installed 'token arguments'
	echo "PASS $SCEN"
}

sc_bad_addresses() {
	# A value that could carry a line into agent.conf is refused before any change.
	setup_host
	mkhub 3
	for bad in '10.0.0.5
evil=1' '10.0.0.5 x' 'not-an-ip' ''; do
		if printf %s "$TOKEN" | sh /tmp/ctrlz-node.sh --hub hub.example --pin "$PIN" --token-stdin --root "$ROOTSHA" \
			--dns-bind-ip "$bad" --proxy-bind-ip 10.0.0.6 >/tmp/out 2>&1; then fail "address accepted: $bad"; fi
	done
	nothing_installed 'bad addresses'
	# Strings that pass a check of characters and are not addresses the agent accepts are
	# refused as well, before the token goes to the hub (p4n-W5c-r6-3).
	for bad in 10.0.0.256 0.0.0.0 1.2.3 :: 1..2 256.1.1.1 ab.cd 224.0.0.1 ff02::1; do
		if printf %s "$TOKEN" | sh /tmp/ctrlz-node.sh --hub hub.example --pin "$PIN" --token-stdin --root "$ROOTSHA" \
			--dns-bind-ip "$bad" --proxy-bind-ip 10.0.0.6 >/tmp/out 2>&1; then fail "address accepted: $bad"; fi
		# Refused at the resolver check (not an address) or by ctrlz-verify (not one it runs with).
		grep -qE 'not one the node can run with|is not an address' /tmp/out || fail "no message for $bad: $(cat /tmp/out)"
	done
	# A value that cannot be put in the one form is refused before the token directory is made and
	# before any byte is fetched, as server.sh refuses it.
	rm -f /var/log/stub/fetch.log
	if printf %s "$TOKEN" | sh /tmp/ctrlz-node.sh --hub hub.example --pin "$PIN" --token-stdin --root "$ROOTSHA" \
		--dns-bind-ip 10.0.0.05 --proxy-bind-ip 10.0.0.6 >/tmp/out 2>&1; then fail 'a leading zero was accepted'; fi
	grep -q 'is not an address' /tmp/out || fail "no early refusal: $(cat /tmp/out)"
	[ ! -s /var/log/stub/fetch.log ] || fail 'something was fetched before the address was refused'
	for bad in 10.0.0.1, ,10.0.0.1 10.0.0.1,,10.0.0.2 10.0.0.1,0.0.0.0; do
		if printf %s "$TOKEN" | sh /tmp/ctrlz-node.sh --hub hub.example --pin "$PIN" --token-stdin --root "$ROOTSHA" \
			--dns-bind-ip 10.0.0.5 --proxy-bind-ip 10.0.0.6 --panel-addrs "$bad" >/tmp/out 2>&1; then fail "panel addrs accepted: $bad"; fi
	done
	grep -q 'install/bundle' /var/log/stub/fetch.log 2>/dev/null && fail 'the bundle was fetched with a token for a bad address'
	nothing_installed 'bad addresses, semantic'
	# D82: the third address is both options or neither, and never another role's address.
	for bad in '--free-bind-ip 10.0.0.7' '--free-advertised-ip 203.0.113.7' '--free-bind-ip 10.0.0.5 --free-advertised-ip 203.0.113.7' '--free-bind-ip 10.0.0.7 --free-advertised-ip 203.0.113.6' '--free-bind-ip 10.0.0.7 --free-advertised-ip 203.0.113.7 --free-outgoing-ip 10.0.0.7'; do
		# shellcheck disable=SC2086
		if printf %s "$TOKEN" | sh /tmp/ctrlz-node.sh --hub hub.example --pin "$PIN" --token-stdin --root "$ROOTSHA" \
			--dns-bind-ip 10.0.0.5 --dns-advertised-ip 203.0.113.5 --proxy-bind-ip 10.0.0.6 --proxy-advertised-ip 203.0.113.6 $bad >/tmp/out 2>&1; then fail "free addresses accepted: $bad"; fi
	done
	nothing_installed 'bad free addresses'
	# And good ones, IPv6 among them, pass the check.
	"$W/bin/verify-lab" addr 10.0.0.5 2001:db8::5 || fail 'good addresses refused'
	echo "PASS $SCEN"
}

# An upgrade after an install, through the real upgrade code, the root-owned
# ctrlz-verify and apply.sh. N11 runs again afterwards (7.1).
sc_upgrade() {
	setup_host
	mkhub 3
	run_install >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'install'
	}
	check_layout

	mkhub 4 "$W/bin/verify-lab" 1.20.0-1
	mkdir -p /var/lib/ctrlz/bundles/node
	cp -r /hub/install/bundle/4 /var/lib/ctrlz/bundles/node/4
	chown -R ctrlz-agent:ctrlz /var/lib/ctrlz/bundles
	# An earlier run's rendered configs: a new --free-outgoing-ip or template must not
	# leave them behind for the agent to refuse (p4n-MC-r1-6).
	printf 'old\n' >/etc/ctrlz/unbound/identified.conf
	printf 'old\n' >/etc/ctrlz/unbound/free.conf
	printf 'x\n' >/etc/ctrlz/unbound/keep.me
	before=$(cat /usr/local/bin/ctrlz-node)
	: >/var/log/stub/calls.log
	: >/var/log/stub/apt.log
	# A node installed by a build with no memory ceiling and no traceback setting: the upgrade
	# is what brings both to it (check_layout below), and reloads systemd before the restart.
	rm -rf /etc/systemd/system/ctrlz-dns.service.d
	sed -i '/^MemoryMax=/d; /^MemorySwapMax=/d; /^Environment=GOTRACEBACK=/d; /^StandardError=/d; /^StandardOutput=/d' /etc/systemd/system/ctrlz-dns.service /etc/systemd/system/ctrlz-agent.service /etc/systemd/system/ctrlz-proxy.service /etc/systemd/system/ctrlz-block.service /etc/systemd/system/ctrlz-upgrade.service
	# What a dns that was taken over could leave in the spool: a directory of its own with files
	# in it, which the agent cannot remove, and a link. The upgrade takes both away, follows
	# neither, and leaves the files.
	mkdir -p /var/lib/ctrlz/spool/log/theirs/deeper /var/lib/ctrlz/spool/bad/theirs
	echo x >/var/lib/ctrlz/spool/log/theirs/deeper/x
	ln -s /etc/ctrlz /var/lib/ctrlz/spool/cnt/link
	ln -s /etc/ctrlz/agent.conf /var/lib/ctrlz/spool/log/theirs/conf
	echo x >/var/lib/ctrlz/spool/log/a-file
	chown -R ctrlz-dns:ctrlz /var/lib/ctrlz/spool/log/theirs
	chmod 0700 /var/lib/ctrlz/spool/log/theirs
	"$W/bin/upgradeshim" 4 >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'upgrade'
	}
	[ -e /var/lib/ctrlz/spool/log/theirs ] && fail 'a directory of dns stayed in the spool'
	[ -e /var/lib/ctrlz/spool/bad/theirs ] && fail 'a directory stayed in spool/bad'
	[ -L /var/lib/ctrlz/spool/cnt/link ] && fail 'a link stayed in the spool'
	[ -f /etc/ctrlz/agent.conf ] || fail 'the cleaning of the spool followed a link'
	[ -f /var/lib/ctrlz/spool/log/a-file ] || fail 'the cleaning of the spool took a file'
	rm -f /var/lib/ctrlz/spool/log/a-file
	after=$(cat /usr/local/bin/ctrlz-node)
	[ "$after" != "$before" ] || fail 'the binary did not change'
	eq "$(cat /etc/ctrlz/versions/node)" 4 'version after the upgrade'
	eq "$(cat /etc/ctrlz/versions/node.running)" 4 'running version after the upgrade'
	grep -qE '^systemctl restart ctrlz-agent.service ctrlz-dns.service ctrlz-proxy.service ctrlz-block.service ctrlz-xrayctl.service' /var/log/stub/calls.log || fail 'units not restarted'
	reload=$(grep -n '^systemctl daemon-reload' /var/log/stub/calls.log | head -1 | cut -d: -f1)
	restart=$(grep -n '^systemctl restart ctrlz-agent' /var/log/stub/calls.log | head -1 | cut -d: -f1)
	[ -n "$reload" ] && [ "$reload" -lt "$restart" ] || fail 'systemd was not reloaded before the units were restarted'
	check_unbound_conf_reset 'an upgrade'
	eq "$(dpkg-query -W -f='${Version}' unbound)" 1.20.0-1 'unbound after the upgrade'
	check_layout
	# The agent's keys and the host's identity are untouched by an upgrade.
	eq "$(cat /etc/ctrlz/agent.conf | head -n 2 | tail -n 1)" hub=hub.example 'agent.conf kept'
	[ -e /var/lib/ctrlz/keys/enroll.token ] || fail 'an upgrade removed the keys of the host'
	ls /var/lib/ctrlz-upgrade-* >/dev/null 2>&1 && fail 'staging left behind'
	no_leak upgrade
	# The root-owned copies of this bundle and of the one that ran before it, each with its
	# manifest (p6-ops 7.3), closed to everyone but root.
	for kv in 3 4; do
		[ -f "/var/lib/ctrlz-upgrade/node/$kv/manifest.json" ] || fail "no kept copy of bundle $kv"
		[ -f "/var/lib/ctrlz-upgrade/node/$kv/bin/ctrlz-node" ] || fail "the kept copy of bundle $kv holds no binary"
	done
	eq "$(own_of /var/lib/ctrlz-upgrade/node/4)" root:root 'owner of the kept copy'
	eq "$(mode_of /var/lib/ctrlz-upgrade/node/4)" 700 'mode of the kept copy'
	eq "$(mode_of /var/lib/ctrlz-upgrade)" 710 'mode of the upgrade directory'
	eq "$(own_of /var/lib/ctrlz-upgrade)" root:ctrlz 'owner of the upgrade directory'
	# Both copies are what a rollback may install from: nothing in them but the listed files (a scratch file of
	# apply.sh in the staging directory would end up here and make every rollback refuse).
	for kv in 3 4; do
		/usr/local/sbin/ctrlz-verify kept --dir "/var/lib/ctrlz-upgrade/node/$kv" --version "$kv" >/tmp/out 2>&1 || {
			cat /tmp/out
			fail "ctrlz-verify kept refused the copy of bundle $kv after an upgrade"
		}
	done

	# Not above the installed version: refused, nothing changes.
	"$W/bin/upgradeshim" 4 >/tmp/out 2>&1 && fail 'an upgrade to the installed version ran'
	"$W/bin/upgradeshim" 3 >/tmp/out 2>&1 && fail 'a downgrade ran'
	eq "$(cat /etc/ctrlz/versions/node)" 4 'version after refused upgrades'
	echo "PASS $SCEN"
}

sc_upgrade_tampered() {
	setup_host
	mkhub 3
	run_install >/tmp/out 2>&1 || fail 'install'
	mkhub 5
	mkdir -p /var/lib/ctrlz/bundles/node
	cp -r /hub/install/bundle/5 /var/lib/ctrlz/bundles/node/5
	# The agent, which owns this directory, swaps a file after downloading it.
	printf 'evil' >/var/lib/ctrlz/bundles/node/5/bin/ctrlz-node
	before=$(cat /usr/local/bin/ctrlz-node)
	: >/var/log/stub/calls.log
	"$W/bin/upgradeshim" 5 >/tmp/out 2>&1 && fail 'a tampered bundle was installed'
	eq "$(cat /usr/local/bin/ctrlz-node)" "$before" 'the binary changed'
	eq "$(cat /etc/ctrlz/versions/node)" 3 'version after a refused upgrade'
	grep -qE '^systemctl (start|restart)' /var/log/stub/calls.log 2>/dev/null && fail 'a unit was restarted'

	# An unsigned/under-signed bundle of version 6.
	mkhub 6 "$W/bin/verify-lab" 1.19.2-1ubuntu3.1 online
	cp -r /hub/install/bundle/6 /var/lib/ctrlz/bundles/node/6
	"$W/bin/upgradeshim" 6 >/tmp/out 2>&1 && fail 'a bundle signed outside the grant was installed'
	eq "$(cat /etc/ctrlz/versions/node)" 3 'version after a refused upgrade'
	# A symlink where a file should be: never followed.
	mkhub 7
	cp -r /hub/install/bundle/7 /var/lib/ctrlz/bundles/node/7
	rm /var/lib/ctrlz/bundles/node/7/bin/ctrlz-node
	ln -s /etc/shadow /var/lib/ctrlz/bundles/node/7/bin/ctrlz-node
	"$W/bin/upgradeshim" 7 >/tmp/out 2>&1 && fail 'a symlinked file was installed'
	eq "$(cat /etc/ctrlz/versions/node)" 3 'version after a refused upgrade'
	echo "PASS $SCEN"
}

# Stock Ubuntu server images carry systemd-timesyncd, which conflicts with chrony
# (both provide time-daemon). apt runs for real here (the wrapper only injects
# failures), so the install must take timesyncd out in the same transaction that
# brings chrony in, wait for a held dpkg lock, stop with nothing removed when
# another package depends on timesyncd, and leave the host as it was when apt fails
# (p4n-W5c-r5-1 to r5-4, r5-8).
sc_timesyncd() {
	setup_host
	mkhub 3
	mkdeb systemd-timesyncd 255.4 'Provides: time-daemon\nConflicts: time-daemon'
	mkdeb needs-timesyncd 1 'Depends: systemd-timesyncd'
	dpkg -i /tmp/debs/systemd-timesyncd_255.4_all.deb /tmp/debs/needs-timesyncd_1_all.deb >/dev/null 2>&1 || fail 'the stand-ins of the stock host did not install'
	installed() { dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null; }
	# A host with NTP settings of its own: its chrony.conf must survive every failed
	# attempt below.
	mkdir -p /etc/chrony
	printf 'pool ntp.example.invalid iburst\n' >/etc/chrony/chrony.conf
	host_untouched() {
		eq "$(cat /etc/chrony/chrony.conf)" 'pool ntp.example.invalid iburst' "$1: the host chrony.conf"
		[ ! -e /etc/chrony/chrony.conf.ctrlz-orig ] || fail "$1: a copy of the host chrony.conf was left behind"
		eq "$(installed systemd-timesyncd)" installed "$1: timesyncd"
		[ "$(installed chrony)" != installed ] || fail "$1: chrony is installed"
		grep -qE '^systemctl (start|restart|enable) ctrlz' /var/log/stub/calls.log 2>/dev/null && fail "$1: a unit was started"
		grep -q 'systemd-timesyncd' /var/log/stub/calls.log && fail "$1: timesyncd was stopped or disabled"
		[ ! -e /usr/sbin/policy-rc.d ] || fail "$1: policy-rc.d was left behind"
		return 0
	}

	# Another package depends on timesyncd: apt's dry run would remove it too, so the
	# install refuses before anything on the host changed. No mask, no chrony.conf.
	: >/var/log/stub/calls.log
	if run_install >/tmp/out 2>&1; then fail 'the install passed although a package depends on systemd-timesyncd'; fi
	grep -q 'would remove other packages' /tmp/out || fail "no message: $(cat /tmp/out)"
	eq "$(installed needs-timesyncd)" installed 'the dependent package'
	host_untouched 'dependent package'
	grep -q '^systemctl mask' /var/log/stub/calls.log && fail 'a mask was set before the dry run passed'
	dpkg --purge needs-timesyncd >/dev/null 2>&1 || fail 'purge of the dependent'

	# A bundle that does not resolve fails in apt's dry run, with the host unchanged.
	: >/stubcfg/fail-apt-sim
	: >/var/log/stub/calls.log
	if run_install >/tmp/out 2>&1; then fail 'the install passed with an unresolvable bundle'; fi
	grep -q 'do not resolve' /tmp/out || fail 'no message for the failed dry run'
	host_untouched 'failed dry run'
	grep -q '^systemctl mask' /var/log/stub/calls.log && fail 'a mask was set before the dry run passed'
	rm -f /stubcfg/fail-apt-sim

	# The real run fails (a lock that outlasts the timeout): apt changed nothing, so
	# timesyncd is still there, and the chrony.conf and the masks the install put in
	# place for apt are taken away again.
	: >/stubcfg/fail-apt-once
	: >/var/log/stub/calls.log
	if run_install >/tmp/out 2>&1; then fail 'the install passed with a failing apt'; fi
	grep -q 'did not install' /tmp/out || fail 'no message for the failed apt'
	host_untouched 'failed apt'
	grep -q '^systemctl unmask unbound.service' /var/log/stub/calls.log || fail 'the masks were not undone'
	grep -q 'no time daemon' /tmp/out && fail 'a message about a missing time daemon'

	# The dpkg lock is held for a few seconds: the install waits for it (before it looks at dpkg's
	# journal, and apt again in the run that removes timesyncd; a purge by hand did not wait,
	# p4n-W5c-r5-3).
	perl -e 'use Fcntl; open(F, ">>", "/var/lib/dpkg/lock-frontend") or die; my $l = pack("ssx4qqix4", F_WRLCK, 0, 0, 0, 0); fcntl(F, F_SETLK, $l) or die "lock: $!"; sleep 6' &
	holder=$!
	sleep 1
	: >/var/log/stub/calls.log
	t0=$(date +%s)
	run_install >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'install on a host with systemd-timesyncd and a held dpkg lock'
	}
	[ $(($(date +%s) - t0)) -ge 3 ] || fail 'the install did not wait for the dpkg lock (is the lock really held?)'
	wait "$holder" 2>/dev/null
	[ "$(installed systemd-timesyncd)" != installed ] || fail 'systemd-timesyncd is still installed'
	eq "$(installed chrony)" installed 'chrony'
	grep -q 'systemd-timesyncd-' /var/log/stub/apt.log || fail 'timesyncd was not removed in the apt transaction'
	grep -q 'dpkg --purge' /var/log/stub/calls.log && fail 'dpkg --purge was run by hand'
	eq "$(cat /etc/chrony/chrony.conf.ctrlz-orig)" 'pool ntp.example.invalid iburst' 'the host chrony.conf kept as ctrlz-orig'
	grep -q 'stop systemd-timesyncd.service' /var/log/stub/calls.log || fail 'a running timesyncd was not stopped'
	# Nothing but the one package was removed.
	for p in unbound dns-root-data nftables polkitd; do
		eq "$(installed "$p")" installed "package $p"
	done
	echo "PASS $SCEN"
}

# An upgrade that brings a newer unbound package replaces /usr/sbin/unbound, but the
# running ctrlz-unbound keeps the old code; the install restarts a unit whose binary is
# gone from disk and leaves one that runs the current binary (p4n-W5c-r5-7). The
# upgrade also runs through real apt, from an installed older package set.
sc_unbound_restart() {
	setup_host
	mkhub 3
	run_install >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'install'
	}
	mkhub 4 "$W/bin/verify-lab" 1.20.0-1
	mkdir -p /var/lib/ctrlz/bundles/node
	cp -r /hub/install/bundle/4 /var/lib/ctrlz/bundles/node/4
	chown -R ctrlz-agent:ctrlz /var/lib/ctrlz/bundles
	# Two running "unbound" processes: the identified one runs a binary the upgrade
	# replaced (deleted from disk), the free one a binary still in place.
	# The free one maps a library the upgrade replaced (a copy of a real shared object that
	# is gone from disk); its binary is in place (p4n-W5c-r6-6).
	cp /bin/sleep /tmp/unbound-old
	cp /bin/sleep /tmp/unbound-current
	cp "$(ls /usr/lib/x86_64-linux-gnu/libz.so.1.* | head -1)" /usr/lib/ctrlz-test-lib.so
	/tmp/unbound-old 1000 &
	old=$!
	LD_PRELOAD=/usr/lib/ctrlz-test-lib.so /tmp/unbound-current 1000 &
	cur=$!
	sleep 0.2
	grep -q 'ctrlz-test-lib.so' /proc/$cur/maps || fail 'the stand-in process does not map the library'
	rm -f /tmp/unbound-old /usr/lib/ctrlz-test-lib.so
	echo "$old" >/stubcfg/mainpid.ctrlz-unbound.service
	echo "$cur" >/stubcfg/mainpid.ctrlz-unbound-free.service
	: >/var/log/stub/calls.log
	"$W/bin/upgradeshim" 4 >/tmp/out 2>&1 || {
		cat /tmp/out
		kill "$old" "$cur" 2>/dev/null
		fail 'the upgrade'
	}
	kill "$old" "$cur" 2>/dev/null
	eq "$(dpkg-query -W -f='${Version}' unbound)" 1.20.0-1 'unbound after the upgrade'
	grep -q '^systemctl restart ctrlz-unbound.service' /var/log/stub/calls.log || fail 'the Unbound that runs a replaced binary was not restarted'
	grep -q '^systemctl restart ctrlz-unbound-free.service' /var/log/stub/calls.log || fail 'the Unbound that maps a replaced library was not restarted'
	# Order: the units restart before the agent, so the agent finds the new process.
	r=$(grep -n '^systemctl restart ctrlz-unbound.service' /var/log/stub/calls.log | head -1 | cut -d: -f1)
	a=$(grep -n '^systemctl restart ctrlz-agent' /var/log/stub/calls.log | head -1 | cut -d: -f1)
	[ "$r" -lt "$a" ] || fail 'Unbound was restarted after the agent'

	# Processes that run the current binary and map the current files: not restarted. A deleted
	# mapping that is not a system file (a temporary file, /dev/zero) does not count either.
	mkhub 5 "$W/bin/verify-lab" 1.20.0-1
	cp -r /hub/install/bundle/5 /var/lib/ctrlz/bundles/node/5
	chown -R ctrlz-agent:ctrlz /var/lib/ctrlz/bundles
	cp "$(ls /usr/lib/x86_64-linux-gnu/libz.so.1.* | head -1)" /tmp/ctrlz-test-lib.so
	/tmp/unbound-current 1000 &
	cur2=$!
	LD_PRELOAD=/tmp/ctrlz-test-lib.so /tmp/unbound-current 1000 &
	tmpmap=$!
	sleep 0.2
	rm -f /tmp/ctrlz-test-lib.so
	grep -q 'ctrlz-test-lib.so (deleted)' /proc/$tmpmap/maps || fail 'the stand-in process does not hold a deleted mapping'
	echo "$cur2" >/stubcfg/mainpid.ctrlz-unbound.service
	echo "$tmpmap" >/stubcfg/mainpid.ctrlz-unbound-free.service
	: >/var/log/stub/calls.log
	"$W/bin/upgradeshim" 5 >/tmp/out 2>&1 || {
		cat /tmp/out
		kill "$cur2" "$tmpmap" 2>/dev/null
		fail 'the second upgrade'
	}
	kill "$cur2" "$tmpmap" 2>/dev/null
	grep -q '^systemctl restart ctrlz-unbound' /var/log/stub/calls.log && fail 'an Unbound with only current system files was restarted'
	echo "PASS $SCEN"
}

# The agent owns /var/lib/ctrlz, so it can put a symbolic link where a directory or a
# key file is. Root runs chown, chmod and install over those paths during an upgrade
# and a repeat install (7.1, R16): none may follow the link.
sc_planted_links() {
	setup_host
	mkhub 3
	run_install >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'install'
	}
	# The packages are installed; the rest of this scenario repeats refused upgrades and installs, which
	# would run the dpkg work in every one of them for nothing.
	: >/stubcfg/apt-noop
	mkhub 4 "$W/bin/verify-lab" 1.20.0-1
	mkdir -p /var/lib/ctrlz/bundles/node
	cp -r /hub/install/bundle/4 /var/lib/ctrlz/bundles/node/4
	chown -R ctrlz-agent:ctrlz /var/lib/ctrlz/bundles
	mkdir -p /victims
	snap() { stat -c '%U:%G %a %s' "$1"; }

	node_before=$(cat /usr/local/bin/ctrlz-node)
	for d in /var/lib/ctrlz /var/lib/ctrlz/state /var/lib/ctrlz/log /var/lib/ctrlz/blobs /var/lib/ctrlz/quarantine \
		/var/lib/ctrlz/image /var/lib/ctrlz/push /var/lib/ctrlz/keys /var/lib/ctrlz/config /var/lib/ctrlz/bundles \
		/etc/ctrlz/unbound /etc/ctrlz/chrony; do
		v=/victims/$(echo "$d" | tr / _)
		mkdir -p "$v"
		chown root:root "$v"
		chmod 0755 "$v"
		before=$(snap "$v")
		mv "$d" "$d.real"
		ln -s "$v" "$d"
		# The upgrade (the real code, the root-owned verifier, apply.sh) ...
		"$W/bin/upgradeshim" 4 >/tmp/out 2>&1 && fail "an upgrade ran with $d a symbolic link"
		eq "$(snap "$v")" "$before" "target of the link at $d after an upgrade"
		# ... and a repeat install.
		run_install >/tmp/out 2>&1 && fail "a repeat install ran with $d a symbolic link"
		eq "$(snap "$v")" "$before" "target of the link at $d after an install"
		eq "$(cat /usr/local/bin/ctrlz-node)" "$node_before" "the binary changed with $d a link"
		eq "$(cat /etc/ctrlz/versions/node)" 3 "recorded version with $d a link"
		rm "$d"
		mv "$d.real" "$d"
	done

	# A link in the place of a key file: the install replaces the link and never
	# writes through it.
	K=/var/lib/ctrlz/keys
	for f in hub.pin root.json node_ca.pem enroll.token node.key node.crt enroll.pending; do
		printf 'precious %s\n' "$f" >"/victims/file-$f"
		chmod 0644 "/victims/file-$f"
		chown root:root "/victims/file-$f"
		rm -f "$K/$f"
		ln -s "/victims/file-$f" "$K/$f"
	done
	before=$(for f in hub.pin root.json node_ca.pem enroll.token node.key node.crt enroll.pending; do snap "/victims/file-$f"; cat "/victims/file-$f"; done)
	run_install >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'a repeat install over planted key links'
	}
	after=$(for f in hub.pin root.json node_ca.pem enroll.token node.key node.crt enroll.pending; do snap "/victims/file-$f"; cat "/victims/file-$f"; done)
	eq "$after" "$before" 'files the planted key links pointed at'
	for f in hub.pin root.json node_ca.pem enroll.token; do
		[ -f "$K/$f" ] && [ ! -L "$K/$f" ] || fail "keys/$f is not a regular file after the install"
	done
	eq "$(cat $K/hub.pin)" "$PIN" 'keys/hub.pin'
	echo "PASS $SCEN"
}

# A unit that does not stop: the agent could still write the tree, so root does
# not touch it.
sc_agent_running() {
	setup_host
	mkhub 3
	run_install >/tmp/out 2>&1 || fail 'install'
	mkhub 4 "$W/bin/verify-lab" 1.20.0-1
	mkdir -p /var/lib/ctrlz/bundles/node
	cp -r /hub/install/bundle/4 /var/lib/ctrlz/bundles/node/4
	chown -R ctrlz-agent:ctrlz /var/lib/ctrlz/bundles
	before=$(cat /usr/local/bin/ctrlz-node)
	for u in ctrlz-agent.service ctrlz-dns.service ctrlz-proxy.service; do
		echo "$u" >/stubcfg/active
		: >/var/log/stub/calls.log
		"$W/bin/upgradeshim" 4 >/tmp/out 2>&1 && fail "an upgrade ran with $u still active"
		grep -q 'still running' /tmp/out || fail "no message for $u"
		eq "$(cat /usr/local/bin/ctrlz-node)" "$before" "binary with $u active"
		eq "$(cat /etc/ctrlz/versions/node)" 3 "version with $u active"
		grep -qE '^systemctl (start|restart|enable)' /var/log/stub/calls.log && fail "a unit was started with $u active"
	done
	rm -f /stubcfg/active
	echo "PASS $SCEN"
}

# drop_accounts removes what a refused install already made, so the next case starts clean.
drop_accounts() {
	for u in intruder ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-unbound ctrlz-unbound-free; do userdel "$u" >/dev/null 2>&1; done
	for g in ctrlz ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-unbound ctrlz-unbound-free ctrlz-unbound-cfg; do groupdel "$g" >/dev/null 2>&1; done
	return 0
}

# Accounts that exist already must be what accounts.conf says, and no other account
# may have a declared group as its primary group (that is not in the member list).
sc_account_drift() {
	setup_host
	mkhub 3
	groupadd --system ctrlz
	useradd --system -M -s /usr/sbin/nologin -g ctrlz intruder
	if run_install >/tmp/out 2>&1; then fail 'the install passed with an account whose primary group is ctrlz'; fi
	grep -q 'primary group of' /tmp/out || fail 'no message for the primary group'
	grep -qE '^systemctl (start|restart|enable)' /var/log/stub/calls.log 2>/dev/null && fail 'a unit was started'
	drop_accounts

	# A declared account that exists with a shell.
	groupadd --system ctrlz-dns
	useradd --system -M -s /bin/sh -g ctrlz-dns ctrlz-dns
	if run_install >/tmp/out 2>&1; then fail 'the install passed with ctrlz-dns having a shell'; fi
	grep -q 'has a shell' /tmp/out || fail 'no message for the shell'
	drop_accounts

	# A declared account with another primary group.
	groupadd --system ctrlz-agent
	useradd --system -M -s /usr/sbin/nologin -g nogroup ctrlz-agent
	if run_install >/tmp/out 2>&1; then fail 'the install passed with ctrlz-agent in another primary group'; fi
	grep -q 'another primary group' /tmp/out || fail 'no message for the primary group of a declared user'
	[ ! -e /usr/local/bin/ctrlz-node ] || fail 'the binary was installed'
	drop_accounts

	# A declared account that belongs to a group outside accounts.conf (docker would
	# hand a compromised agent root through a socket it can still reach).
	groupadd docker
	groupadd --system ctrlz-dns
	useradd --system -M -s /usr/sbin/nologin -g ctrlz-dns -G docker ctrlz-dns
	if run_install >/tmp/out 2>&1; then fail 'the install passed with ctrlz-dns in the docker group'; fi
	grep -q 'is in the groups' /tmp/out || fail "no message for a group outside accounts.conf: $(cat /tmp/out)"
	[ ! -e /usr/local/bin/ctrlz-node ] || fail 'the binary was installed with a docker member'
	drop_accounts
	groupdel docker

	# A declared account with UID 0 (systemd skips polkit for root).
	groupadd --system ctrlz-agent
	useradd -o -u 0 -M -s /usr/sbin/nologin -g ctrlz-agent ctrlz-agent
	if run_install >/tmp/out 2>&1; then fail 'the install passed with a UID 0 ctrlz-agent'; fi
	grep -q 'outside the system range' /tmp/out || fail "no message for UID 0: $(cat /tmp/out)"
	[ ! -e /usr/local/bin/ctrlz-node ] || fail 'the binary was installed with a UID 0 agent'
	echo "PASS $SCEN"
}


# An upgrade that fails must not leave the node down (p4n-W5c-r3-1). apt fails before
# anything is stopped; a later step (sysctl) fails after the stop, and the units that
# were running are started again.
sc_upgrade_failure() {
	setup_host
	mkhub 3
	run_install >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'install'
	}
	mkhub 4 "$W/bin/verify-lab" 1.20.0-1
	mkdir -p /var/lib/ctrlz/bundles/node
	cp -r /hub/install/bundle/4 /var/lib/ctrlz/bundles/node/4
	chown -R ctrlz-agent:ctrlz /var/lib/ctrlz/bundles
	printf '%s\n' ctrlz-agent.service ctrlz-dns.service ctrlz-proxy.service >/stubcfg/running
	running_all() {
		for u in ctrlz-agent.service ctrlz-dns.service ctrlz-proxy.service; do
			grep -qxF "$u" /stubcfg/running || fail "$1: $u is not running"
		done
	}

	# apt cannot run (a held dpkg lock past the timeout, a package that does not
	# resolve): the services were never stopped.
	: >/stubcfg/fail-apt
	: >/var/log/stub/calls.log
	rm -f /var/log/stub/apt.state
	"$W/bin/upgradeshim" 4 >/tmp/out 2>&1 && fail 'an upgrade passed with apt failing'
	grep -q 'did not install' /tmp/out || fail 'no message for the failed apt'
	grep -q '^systemctl stop' /var/log/stub/calls.log && fail 'a unit was stopped before apt had run'
	running_all 'after a failed apt'
	eq "$(cat /etc/ctrlz/versions/node)" 3 'version after a failed apt'
	grep -q 'DPkg::Lock::Timeout=300' /var/log/stub/apt.log || fail 'apt does not wait for the dpkg lock'
	# While apt ran: no service may start, the node's chrony.conf was in place, the
	# distribution's Unbound was masked; afterwards policy-rc.d is gone.
	grep -qx 'policy-rc.d exit 101' /var/log/stub/apt.state || fail 'policy-rc.d did not forbid starts during apt'
	# The marked file the install wrote expires on its own: if the script were killed
	# (SIGKILL, power cut) the file would stay, and after an hour it must stop
	# forbidding (p4n-W5c-r4-5). Its stamp is rewritten to an old one here.
	[ -f /var/log/stub/policy-rc.d.copy ] || fail 'no copy of the policy-rc.d the install wrote'
	cp /var/log/stub/policy-rc.d.copy /tmp/prc-fresh
	sed 's/ - [0-9][0-9]* ))/ - 1000000000 ))/' /var/log/stub/policy-rc.d.copy >/tmp/prc-old
	chmod 0755 /tmp/prc-fresh /tmp/prc-old
	grep -q -- '- 1000000000 ))' /tmp/prc-old || fail 'the policy-rc.d carries no stamp'
	/tmp/prc-fresh chrony start
	eq "$?" 101 'a fresh policy-rc.d'
	/tmp/prc-old chrony start
	eq "$?" 0 'an expired policy-rc.d'
	grep -qx 'chrony.conf ours' /var/log/stub/apt.state || fail 'the node chrony.conf was not in place before apt'
	grep -qx 'unbound masked' /var/log/stub/apt.state || fail 'the distribution Unbound was not masked before apt'
	[ ! -e /usr/sbin/policy-rc.d ] || fail 'policy-rc.d was left behind after a failed apt'
	rm -f /stubcfg/fail-apt

	# A step after the stop fails: the units come back, and nothing is half-recorded.
	: >/stubcfg/fail-sysctl
	: >/var/log/stub/calls.log
	"$W/bin/upgradeshim" 4 >/tmp/out 2>&1 && fail 'an upgrade passed with sysctl failing'
	grep -q '^systemctl stop' /var/log/stub/calls.log || fail 'the units were not stopped before the failing step'
	running_all 'after a failed sysctl'
	eq "$(cat /etc/ctrlz/versions/node)" 3 'version after a failed sysctl'
	[ ! -e /usr/sbin/policy-rc.d ] || fail 'policy-rc.d was left behind'
	rm -f /stubcfg/fail-sysctl

	# And the upgrade then goes through.
	"$W/bin/upgradeshim" 4 >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'the upgrade after the failures'
	}
	eq "$(cat /etc/ctrlz/versions/node)" 4 'version after the upgrade'
	running_all 'after the upgrade'
	rm -f /stubcfg/running
	echo "PASS $SCEN"
}

# The host's own apt took a newer unbound than the bundle carries: the upgrade keeps it
# and does not hand apt the older package (p4n-W5c-r3-2). An administrator's own
# policy-rc.d comes back (the node's is only there while apt runs).
sc_newer_package() {
	setup_host
	mkhub 3 "$W/bin/verify-lab" 1.20.0-1
	run_install >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'install'
	}
	eq "$(dpkg-query -W -f='${Version}' unbound)" 1.20.0-1 'unbound after the install'
	mkhub 4 "$W/bin/verify-lab" 1.19.2-1ubuntu3.1
	mkdir -p /var/lib/ctrlz/bundles/node
	cp -r /hub/install/bundle/4 /var/lib/ctrlz/bundles/node/4
	chown -R ctrlz-agent:ctrlz /var/lib/ctrlz/bundles
	printf '#!/bin/sh\n# the administrator'"'"'s own\nexit 0\n' >/usr/sbin/policy-rc.d
	chmod 0755 /usr/sbin/policy-rc.d
	: >/var/log/stub/apt.log
	"$W/bin/upgradeshim" 4 >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'the upgrade with a newer installed package'
	}
	grep -q 'unbound_' /var/log/stub/apt.log && fail 'apt was handed the older unbound'
	grep -q 'chrony_' /var/log/stub/apt.log || fail 'the other packages were not passed to apt'
	eq "$(dpkg-query -W -f='${Version}' unbound)" 1.20.0-1 'unbound after the upgrade'
	eq "$(cat /etc/ctrlz/versions/node)" 4 'version after the upgrade'
	grep -q "the administrator's own" /usr/sbin/policy-rc.d || fail "the administrator's policy-rc.d was not restored"
	[ ! -e /usr/sbin/policy-rc.d.ctrlz-saved ] || fail 'the saved policy-rc.d was left behind'
	echo "PASS $SCEN"
}

# Every bundle file is fetched with the size the signed manifest lists as its limit,
# not the global cap (p4n-W5c-r2-1, r2-6).
check_download_bounds() {
	"$W/bin/verify-lab" sizes --root /hub/install/root.json --manifest "/hub/install/bundle/$1/manifest.json" --version "$1" >/tmp/sizes || fail 'sizes of the bundle'
	[ -s /tmp/sizes ] || fail 'the bundle lists no file'
	while read -r sz p; do
		[ "$sz" != 0 ] || sz=1
		grep -q -- "--max-filesize $sz .*/install/bundle/$1/$p\$" /var/log/stub/curl.args || fail "the download of $p is not bounded by its listed size $sz"
	done </tmp/sizes
}

# A hub under the pin that serves more bytes than the manifest lists is cut off by
# the download bound, before ctrlz-verify check and before anything is installed.
sc_oversized() {
	setup_host
	mkhub 3
	f=/hub/install/bundle/3/bin/ctrlz-node
	head -c 1048576 /dev/zero >>"$f"
	if run_install >/tmp/out 2>&1; then fail 'an oversized bundle file installed'; fi
	grep -q 'fetching /install/bundle/3/bin/ctrlz-node failed' /tmp/out || fail "the download was not cut off by its bound: $(cat /tmp/out)"
	grep -q 'bin/ctrlz-node' /var/log/stub/refused-size.log || fail 'curl did not refuse the oversized body'
	ls /var/tmp/ctrlz-install.* >/dev/null 2>&1 && fail 'the oversized download was left on disk'
	nothing_installed 'oversized file'
	no_leak 'oversized file'
	echo "PASS $SCEN"
}

# Host quirks the container cannot have by itself (p4n-W5c-r2-2, r2-5): a host where
# AppArmor is not in force but apparmor_parser is installed, and a stock Ubuntu Server
# with apport.
sc_host_quirks() {
	setup_host
	mkhub 3
	# apparmor_parser is there and fails, as it can where the LSM is off; aa-enabled says so.
	printf '#!/bin/sh\necho "$0 $*" >>/var/log/stub/apparmor.log\nexit 1\n' >/usr/local/bin/apparmor_parser
	printf '#!/bin/sh\nexit 1\n' >/usr/local/bin/aa-enabled
	chmod 0755 /usr/local/bin/apparmor_parser /usr/local/bin/aa-enabled
	mkdir -p /etc/apparmor.d /usr/lib/systemd/system
	: >/etc/apparmor.d/usr.sbin.unbound
	: >/etc/apparmor.d/usr.sbin.chronyd
	printf '[Service]\nExecStart=/bin/true\n' >/usr/lib/systemd/system/apport.service
	run_install >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'the install stopped on a host without AppArmor'
	}
	[ ! -e /var/log/stub/apparmor.log ] || fail 'apparmor_parser ran where AppArmor is not in force'
	grep -q '^systemctl disable --now apport.service' /var/log/stub/calls.log || fail 'apport was not stopped'
	grep -q '^systemctl mask apport.service' /var/log/stub/calls.log || fail 'apport was not masked'
	grep -q '^kernel.core_pattern = |/usr/lib/systemd/systemd-coredump ' /etc/sysctl.d/60-ctrlz.conf || fail 'the core pattern is not set'
	grep -q '^sysctl -p /etc/sysctl.d/60-ctrlz.conf' /var/log/stub/calls.log || fail 'the sysctl file was not applied'

	# Where AppArmor is in force, a profile that does not load still stops the install.
	printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/aa-enabled
	if run_install >/tmp/out2 2>&1; then fail 'a failing profile reload was ignored where AppArmor is in force'; fi
	grep -q 'did not reload' /tmp/out2 || fail 'no message for the profile reload'
	[ -s /var/log/stub/apparmor.log ] || fail 'apparmor_parser did not run where AppArmor is in force'
	echo "PASS $SCEN"
}

# apt's configuration on the host may set APT::Get::Purge: the dry run then prints Purg and
# not Remv, and the check of what would go away must still see it (p4n-W5c-r6-4).
sc_apt_purge() {
	setup_host
	mkhub 3
	mkdeb other-timed 1 'Provides: time-daemon\nConflicts: time-daemon'
	dpkg -i /tmp/debs/other-timed_1_all.deb >/dev/null 2>&1 || fail 'the stand-in time daemon did not install'
	mkdir -p /etc/apt/apt.conf.d
	printf 'APT::Get::Purge "true";\n' >/etc/apt/apt.conf.d/99-purge
	if run_install >/tmp/out 2>&1; then
		cat /tmp/out
		fail 'the install passed although it would purge another time daemon'
	fi
	grep -q 'would remove other packages' /tmp/out || fail "no message: $(cat /tmp/out)"
	eq "$(dpkg-query -W -f='${db:Status-Status}' other-timed 2>/dev/null)" installed 'the other time daemon'
	[ ! -e /usr/sbin/policy-rc.d ] || fail 'policy-rc.d was left behind'
	echo "PASS $SCEN"
}

# locked_debs VERSION: the shape of Ubuntu's Python. The language and the embedded library each
# need exactly their own version of the common part, and unbound needs any embedded library.
locked_debs() {
	mkdeb lang-lib "$1" 'Source: lang'
	mkdeb lang-embed "$1" "Source: lang\nDepends: lang-lib (= $1)"
}
locked_bundle() {
	mkdeb unbound 1.19.2-1ubuntu3.1 'Depends: lang-embed (>= 1)'
	mkdeb resolver-lib 2 'Source: unbound (1.19.2-1ubuntu3.1)'
	locked_debs 2
}

# The host's language is one update behind the bundle's library (a stock Ubuntu server with the
# Python of its image and a bundle built after a Python update). Its library serves unbound as it
# is, so the install leaves all of the language alone, says so, and still brings a library built
# with unbound up to the bundle's version. A host that lacks the library cannot take
# the newer one either: it is refused with apt's reason, and nothing changes.
sc_locked_library() {
	setup_host
	rm -rf /tmp/debs
	mkdir -p /tmp/debs
	mkdeb lang 1 'Depends: lang-lib (= 1)'
	locked_debs 1
	mkdeb resolver-lib 1 'Source: unbound'
	dpkg -i /tmp/debs/lang-lib_1_all.deb /tmp/debs/lang_1_all.deb /tmp/debs/resolver-lib_1_all.deb >/dev/null 2>&1 || fail 'the stand-in language did not install'
	cp /tmp/debs/lang-embed_1_all.deb /tmp/lang-embed.deb
	EXTRA_DEBS=locked_bundle mkhub 3
	if run_install >/tmp/out 2>&1; then
		cat /tmp/out
		fail 'the install passed on a host without the library, whose language locks an older common part'
	fi
	grep -q 'do not resolve; no package was changed' /tmp/out || fail "no message: $(cat /tmp/out)"
	grep -q '^ctrlz-install: apt: .*lang-embed .*lang-lib (= 2)' /tmp/out || fail "apt's reason is not named: $(cat /tmp/out)"
	eq "$(dpkg-query -W -f='${db:Status-Status}' unbound 2>/dev/null)" '' 'unbound after the refusal'
	eq "$(dpkg-query -W -f='${Version}' lang-lib)" 1 'the common part after the refusal'
	eq "$(dpkg-query -W -f='${Version}' resolver-lib)" 1 'the library of unbound after the refusal'
	[ ! -e /etc/chrony/chrony.conf ] || fail 'the chrony.conf was written before the packages resolved'

	dpkg -i /tmp/lang-embed.deb >/dev/null 2>&1 || fail 'the stand-in library did not install'
	run_install >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'the install on a host one update behind the library'
	}
	eq "$(dpkg-query -W -f='${db:Status-Status}' unbound)" installed 'unbound'
	eq "$(dpkg-query -W -f='${Version}' resolver-lib)" 2 'the library of unbound'
	grep -q '^ctrlz-install: .*stay as this host has them:.* lang-lib' /tmp/out || fail "the packages left alone are not named: $(cat /tmp/out)"
	for p in lang lang-lib lang-embed; do
		eq "$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$p")" 'installed 1' "$p of the host"
	done
	echo "PASS $SCEN"
}

# apt does its work and still ends in an error: unbound is configured, and only the mask
# keeps its unit off. The failure must not undo the masks or the node's chrony.conf; the
# run can be repeated (p4n-W5c-r6-5).
sc_apt_partial() {
	setup_host
	mkhub 3
	mkdir -p /etc/chrony
	printf 'pool ntp.example.invalid iburst\n' >/etc/chrony/chrony.conf
	: >/stubcfg/fail-apt-after
	: >/var/log/stub/calls.log
	if run_install >/tmp/out 2>&1; then fail 'the install passed with a failing apt'; fi
	eq "$(dpkg-query -W -f='${db:Status-Status}' unbound 2>/dev/null)" installed 'unbound after the failed run'
	grep -q '^systemctl unmask' /var/log/stub/calls.log && fail 'a mask of the distribution Unbound was removed while the package is installed'
	grep -q '^sourcedir /etc/ctrlz/chrony' /etc/chrony/chrony.conf || fail 'the node chrony.conf was replaced by the host file while chrony is installed'
	eq "$(cat /etc/chrony/chrony.conf.ctrlz-orig)" 'pool ntp.example.invalid iburst' 'the host chrony.conf kept as ctrlz-orig'
	[ ! -e /usr/sbin/policy-rc.d ] || fail 'policy-rc.d was left behind'
	grep -qE '^systemctl (start|restart|enable) ctrlz' /var/log/stub/calls.log && fail 'a unit was started'
	: >/var/log/stub/calls.log
	run_install >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'the repeated install'
	}
	eq "$(cat /etc/chrony/chrony.conf.ctrlz-orig)" 'pool ntp.example.invalid iburst' 'ctrlz-orig after the repeat'
	echo "PASS $SCEN"
}

# broken_bundle: the bundle holds a newer library than the host, which a package of the host needs.
broken_bundle() {
	mkdeb resolver-lib 2 'Source: unbound'
}

# A host with a broken dependency that the bundle mends. apt refuses files alone on such a host, so
# apply.sh names one package beside them. An interrupted dpkg is refused first, before any change.
sc_apt_broken() {
	setup_host
	EXTRA_DEBS=broken_bundle mkhub 3
	mkdeb resolver-lib 1
	mkdeb hostpkg 1 'Depends: resolver-lib (>= 2)'
	dpkg -i --force-depends /tmp/debs/resolver-lib_1_all.deb /tmp/debs/hostpkg_1_all.deb >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'the packages of the host did not install'
	}
	if /usr/bin/apt-get check >/tmp/out 2>&1; then fail 'the host has no broken dependency: the scenario shows nothing'; fi

	: >/var/lib/dpkg/updates/0000
	if run_install >/tmp/out 2>&1; then fail 'the install ran over an interrupted dpkg'; fi
	grep -qx 'ctrlz-install:   sudo dpkg --configure -a' /tmp/out || fail "the command is not named: $(cat /tmp/out)"
	[ ! -e /var/log/stub/apt.log ] || fail 'apt-get ran over an interrupted dpkg'
	getent passwd ctrlz-agent >/dev/null && fail 'an account was added over an interrupted dpkg'
	[ ! -e /etc/chrony/chrony.conf ] || fail 'the chrony.conf was written over an interrupted dpkg'
	rm -f /var/lib/dpkg/updates/0000

	run_install >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'the install on a host with a broken dependency that the bundle mends'
	}
	eq "$(dpkg-query -W -f='${Version}' resolver-lib)" 2 'the library after the install'
	/usr/bin/apt-get check >/tmp/out 2>&1 || fail "the host is still broken: $(cat /tmp/out)"
	grep -q ' install chrony=4.5-1ubuntu4 ' /var/log/stub/apt.log || fail 'no package was named beside the files'
	echo "PASS $SCEN"
}

# apply-debs: the script run by `ctrlz-node upgrade unbound|os`, driven by hand against real dpkg and
# apt (sources off) with stand-in packages: the record of what `unbound` handed to apt, and the
# rollback that puts back only what that run can have changed (O7-r3-1, -3, -4).
sc_apply_debs() {
	setup_host
	PUTBACK=
	fail() {
		echo "FAIL $SCEN: $*" >&2
		[ -z "$PUTBACK" ] || putback_diag >&2 2>&1
		exit 1
	}
	A="$W/packaging/install/apply-debs.sh"
	ver() { dpkg-query -W -f='${Version}' "$1" 2>/dev/null; }
	st() { dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null; }
	mkset() { # dir unbound-version: unbound and libunbound8 at that version, dns-root-data fixed
		rm -rf /tmp/debs /tmp/debbuild "$1"
		mkdir -p /tmp/debs "$1/debs"
		mkdeb unbound "$2"
		mkdeb libunbound8 "$2"
		mkdeb dns-root-data 2023010101
		cp /tmp/debs/*.deb "$1/debs/"
	}
	run() { sh "$A" "$@" >/tmp/out 2>&1; }
	K=1.19.2-1ubuntu3.1
	N=1.19.2-1ubuntu3.2
	H=1.19.2-1ubuntu3.5
	mkset /tmp/kept "$K"
	mkset /tmp/new "$N"
	mkset /tmp/host "$H"
	mkset /tmp/old 1.19.2-1ubuntu3.0

	# The first install: nothing was installed, so every package is handed to apt.
	run unbound --stage /tmp/kept --before /tmp/rec0 || fail "install of the kept set: $(cat /tmp/out)"
	eq "$(ver unbound)" "$K" 'unbound after the first install'
	eq "$(grep -c . /tmp/rec0)" 3 'lines of the first record'
	grep -qx "unbound $K" /tmp/rec0 || fail "the record has no unbound target: $(cat /tmp/rec0)"

	# An upgrade: the unchanged dns-root-data is recorded as left alone.
	run unbound --stage /tmp/new --before /tmp/rec1 || fail "upgrade: $(cat /tmp/out)"
	eq "$(ver unbound)" "$N" 'unbound after the upgrade'
	eq "$(ver libunbound8)" "$N" 'libunbound8 after the upgrade'
	grep -qx "unbound $N" /tmp/rec1 || fail "rec1: $(cat /tmp/rec1)"
	grep -qx 'dns-root-data -' /tmp/rec1 || fail "rec1 has no dns-root-data line of '-': $(cat /tmp/rec1)"

	# A rollback after that run puts both packages back to the kept set.
	run rollback --stage /tmp/kept --before /tmp/rec1 || fail "rollback: $(cat /tmp/out)"
	eq "$(ver unbound)" "$K" 'unbound after the rollback'
	eq "$(ver libunbound8)" "$K" 'libunbound8 after the rollback'

	# The host's own apt brings unbound to a newer revision after the run: a rollback must leave it,
	# and still put back the package the run alone changed.
	run unbound --stage /tmp/new --before /tmp/rec3 || fail "second upgrade: $(cat /tmp/out)"
	dpkg -i "/tmp/host/debs/unbound_${H}_all.deb" >/dev/null 2>&1 || fail 'the host update of unbound'
	run rollback --stage /tmp/kept --before /tmp/rec3 || fail "rollback over a host update: $(cat /tmp/out)"
	eq "$(ver unbound)" "$H" 'the host update was taken down by the rollback'
	eq "$(ver libunbound8)" "$K" 'libunbound8 was not put back'
	# Nothing left that the run changed: nothing to do.
	run rollback --stage /tmp/kept --before /tmp/rec3 || fail "second rollback: $(cat /tmp/out)"
	grep -q 'nothing to install' /tmp/out || fail "second rollback did something: $(cat /tmp/out)"
	eq "$(ver unbound)" "$H" 'the host update after the second rollback'

	# The command adds what an earlier unfinished run handed to apt: a package at either of its
	# versions is put back, one the record only leaves alone is not, and a host update still stays.
	printf 'unbound %s\nunbound %s\nlibunbound8 -\ndns-root-data -\n' "$N" "$K" >/tmp/rec2
	run rollback --stage /tmp/old --before /tmp/rec2 || fail "rollback over two versions: $(cat /tmp/out)"
	eq "$(ver unbound)" "$H" 'the host update was taken down by a record of two versions'
	printf 'unbound %s\nunbound %s\nlibunbound8 -\ndns-root-data -\n' "$N" "$H" >/tmp/rec2
	run rollback --stage /tmp/kept --before /tmp/rec2 || fail "rollback to the second version: $(cat /tmp/out)"
	eq "$(ver unbound)" "$K" 'unbound at the second version of the record was not put back'
	eq "$(ver libunbound8)" "$K" 'libunbound8 that the record leaves alone'
	dpkg -i "/tmp/host/debs/unbound_${H}_all.deb" >/dev/null 2>&1 || fail 'the host update of unbound, again'

	# Without a record the rollback puts back every owned package that differs.
	run rollback --stage /tmp/kept || fail "rollback without a record: $(cat /tmp/out)"
	eq "$(ver unbound)" "$K" 'unbound after the rollback without a record'

	# A run that stops before apt leaves no record: a version under the floor, and a host that
	# already holds the set.
	rm -f /tmp/rec4 /tmp/rec5
	if run unbound --stage /tmp/old --before /tmp/rec4; then fail 'a set under the floor was installed'; fi
	[ ! -e /tmp/rec4 ] || fail 'a refused run left a record'
	run unbound --stage /tmp/kept --before /tmp/rec5 || fail "repeat of the kept set: $(cat /tmp/out)"
	grep -q 'nothing to install' /tmp/out || fail 'the repeat did something'
	[ ! -e /tmp/rec5 ] || fail 'a run with nothing to install left a record'

	# A package that was absent and that dpkg left half configured is put back too.
	dpkg --purge libunbound8 >/dev/null 2>&1 || fail 'purge of libunbound8'
	mkset /tmp/bad "$N"
	printf '#!/bin/sh\nexit 1\n' >/tmp/debbuild/libunbound8/DEBIAN/postinst
	chmod 0755 /tmp/debbuild/libunbound8/DEBIAN/postinst
	dpkg-deb --root-owner-group --build /tmp/debbuild/libunbound8 "/tmp/bad/debs/libunbound8_${N}_all.deb" >/dev/null || fail 'dpkg-deb of the failing package'
	if run unbound --stage /tmp/bad --before /tmp/rec6; then fail 'a package whose postinst fails was installed'; fi
	[ -s /tmp/rec6 ] || fail 'the failed run left no record'
	case $(st libunbound8) in installed | not-installed | '') fail "libunbound8 is $(st libunbound8), expected a half installed state" ;; esac
	# The kept output holds what dpkg wrote on standard error, which names the package and the
	# script, and a rollback that fails too writes its own file beside it.
	reason='libunbound8.*post-installation script'
	grep -q "$reason" /var/log/ctrlz-apt-unbound.log || fail "the kept output lacks dpkg's reason: $(cat /var/log/ctrlz-apt-unbound.log)"
	: >/stubcfg/fail-apt
	if run rollback --stage /tmp/kept --before /tmp/rec6; then fail 'a rollback with a failing apt passed'; fi
	rm -f /stubcfg/fail-apt
	[ -e /var/log/ctrlz-apt-rollback.log ] || fail 'the failed rollback kept no output'
	grep -q "$reason" /var/log/ctrlz-apt-unbound.log || fail "the rollback wrote over the reason of the install: $(cat /var/log/ctrlz-apt-unbound.log)"
	run rollback --stage /tmp/kept --before /tmp/rec6 || fail "rollback of the half installed package: $(cat /tmp/out)"
	eq "$(ver libunbound8)" "$K" 'libunbound8 after the rollback of the half installed state'
	eq "$(st libunbound8)" installed 'state of libunbound8 after the rollback'

	# The dpkg lock held the way apt holds it (fcntl, which flock(1) does not see): the run waits for it
	# and goes on once it is free (O7-r4-1, -2).
	holdlock() { # seconds
		perl -e 'use Fcntl; open(F, ">>", "/var/lib/dpkg/lock-frontend") or die; my $l = pack("ssx4qqix4", F_WRLCK, 0, 0, 0, 0); fcntl(F, F_SETLK, $l) or die "lock: $!"; sleep $ARGV[0]' "$1" &
		holder=$!
		sleep 1
	}
	rm -f /tmp/rec7
	holdlock 6
	t0=$(date +%s)
	run unbound --stage /tmp/new --before /tmp/rec7 || fail "upgrade under a held lock: $(cat /tmp/out)"
	[ $(($(date +%s) - t0)) -ge 3 ] || fail 'the run did not wait for the dpkg lock held by an fcntl lock'
	wait "$holder" 2>/dev/null
	eq "$(ver unbound)" "$N" 'unbound after the upgrade that waited for the lock'
	grep -qx "unbound $N" /tmp/rec7 || fail "rec7: $(cat /tmp/rec7)"

	# A lock that outlasts the wait stops the run before it records or installs anything, and stops the
	# rollback before it judges the host (a copy of the script with a 3 s wait).
	sed 's/^DPKG_LOCK_WAIT=300$/DPKG_LOCK_WAIT=3/' "$A" >/tmp/apply-short.sh
	grep -qx 'DPKG_LOCK_WAIT=3' /tmp/apply-short.sh || fail 'the wait of the script copy was not shortened'
	rm -f /tmp/rec8
	holdlock 8
	if sh /tmp/apply-short.sh unbound --stage /tmp/kept --before /tmp/rec8 >/tmp/out 2>&1; then fail 'the run went on with a held dpkg lock'; fi
	grep -q 'holds the package lock' /tmp/out || fail "no message for the held lock: $(cat /tmp/out)"
	[ ! -e /tmp/rec8 ] || fail 'a run that waited in vain left a record'
	eq "$(ver unbound)" "$N" 'unbound after the run that waited in vain'
	wait "$holder" 2>/dev/null
	holdlock 8
	if sh /tmp/apply-short.sh rollback --stage /tmp/kept --before /tmp/rec7 >/tmp/out 2>&1; then fail 'the rollback went on with a held dpkg lock'; fi
	grep -q 'could not judge the host' /tmp/out || fail "no message for the rollback: $(cat /tmp/out)"
	eq "$(ver unbound)" "$N" 'unbound after the rollback that waited in vain'
	wait "$holder" 2>/dev/null

	# A run cut while dpkg worked leaves dpkg's journal, on which apt's real run stops and a dry run
	# does not. The next `unbound` run records nothing and names the command; the put-back finishes
	# dpkg itself and gets the kept set back.
	mkset /tmp/cut "$H"
	printf '#!/bin/sh\n%s\n' "$HANG" >/tmp/debbuild/unbound/DEBIAN/preinst
	chmod 0755 /tmp/debbuild/unbound/DEBIAN/preinst
	dpkg-deb --root-owner-group --build /tmp/debbuild/unbound "/tmp/cut/debs/unbound_${H}_all.deb" >/dev/null || fail 'dpkg-deb of the hanging package'
	rm -f /tmp/rec9 /tmp/rec10
	PUTBACK=/tmp/kept/debs
	cut_run sh "$A" unbound --stage /tmp/cut --before /tmp/rec9
	ls /var/lib/dpkg/updates | grep -q '^[0-9]' || fail 'the cut left no dpkg journal'
	if run unbound --stage /tmp/cut --before /tmp/rec10; then fail 'a run over a journal went on'; fi
	grep -qx 'ctrlz-install:   sudo dpkg --configure -a' /tmp/out || fail "the command is not named: $(cat /tmp/out)"
	[ ! -e /tmp/rec10 ] || fail 'a run over a journal left a record'
	run rollback --stage /tmp/kept --before /tmp/rec9 || fail "the put-back after a cut: $(cat /tmp/out)"
	eq "$(ver unbound)" "$K" 'unbound after the put-back that followed a cut'
	eq "$(st unbound)" installed 'state of unbound after the put-back that followed a cut'

	# The same with a broken dependency beside the reinstall. The dependency is built for this, the
	# harder case: unbound on its library at exactly its version, which Ubuntu's unbound does not have
	# (what can break so on a node is between packages of the closure). The cut leaves the library new
	# and unbound to be installed again, and the version to go back to is the one dpkg records.
	DK=1.19.2-1ubuntu3.6
	DH=1.19.2-1ubuntu3.7
	mkdepset() { # dir version [preinst]
		mkset "$1" "$2"
		mkdeb unbound "$2" "Depends: libunbound8 (= $2)"
		if [ -n "${3:-}" ]; then
			printf '#!/bin/sh\n%s\n' "$3" >/tmp/debbuild/unbound/DEBIAN/preinst
			chmod 0755 /tmp/debbuild/unbound/DEBIAN/preinst
		fi
		dpkg-deb --root-owner-group --build /tmp/debbuild/unbound "$1/debs/unbound_$2_all.deb" >/dev/null || fail "dpkg-deb of unbound $2"
	}
	# cut_upgrade FILE: the upgrade to the newer set, cut in unbound's preinst. Whether apt had
	# unpacked the library by then is its own choice of order, so it is made sure of.
	cut_upgrade() {
		rm -f "$1"
		cut_run sh "$A" unbound --stage /tmp/dcut --before "$1"
		[ "$(ver libunbound8)" = "$DH" ] || dpkg --unpack "/tmp/dcut/debs/libunbound8_${DH}_all.deb" >/tmp/dpkg.out 2>&1 || fail 'unpack of the new library'
		eq "$(state unbound)" 'install half-installed reinstreq' 'unbound after the cut'
	}
	mkdepset /tmp/dkept "$DK"
	mkdepset /tmp/dcut "$DH" "$HANG"
	PUTBACK=/tmp/dkept/debs
	run unbound --stage /tmp/dkept --before /tmp/rec11 || fail "install of the depending set: $(cat /tmp/out)"
	cut_upgrade /tmp/rec12
	run rollback --stage /tmp/dkept --before /tmp/rec12 || fail "the put-back over a reinstall and a broken dependency: $(cat /tmp/out)"
	eq "$(state unbound)" 'install installed ok' 'state of unbound after that put-back'
	eq "$(ver unbound)" "$DK" 'unbound after that put-back'
	eq "$(ver libunbound8)" "$DK" 'libunbound8 after that put-back'
	consistent 'after that put-back'

	# The same state met by the next upgrade, after the command it names.
	PUTBACK=/tmp/dcut/debs
	cut_upgrade /tmp/rec13
	dpkg --configure -a >/tmp/dpkg.out 2>&1
	run unbound --stage /tmp/dcut --before /tmp/rec14 || fail "the upgrade over a cut one: $(cat /tmp/out)"
	eq "$(state unbound)" 'install installed ok' 'state of unbound after the upgrade over a cut one'
	eq "$(ver unbound)" "$DH" 'unbound after the upgrade over a cut one'
	consistent 'after the upgrade over a cut one'

	# The host's own apt took a revision newer than the kept set, and the upgrade over it is cut. The
	# way back is then a downgrade of a package that must be installed again, which apt takes only with
	# the pin of 1001.
	DU=1.19.2-1ubuntu3.6.1
	mkdepset /tmp/dhost "$DU"
	dpkg -i "/tmp/dhost/debs/unbound_${DU}_all.deb" "/tmp/dhost/debs/libunbound8_${DU}_all.deb" >/tmp/dpkg.out 2>&1 || fail 'the host update of both packages'
	PUTBACK=/tmp/dkept/debs
	cut_upgrade /tmp/rec15
	# Real apt refuses the same files without a pin, so the put-back below is decided by it.
	if /usr/bin/apt-get -s -y --no-remove --no-install-recommends --allow-downgrades -o Dir::Etc::sourcelist=/dev/null \
		-o Dir::Etc::sourceparts=/dev/null -o Dir::Etc::Preferences=/dev/null -o Dir::Etc::PreferencesParts=/dev/null \
		install "unbound=$DK" "/tmp/dkept/debs/unbound_${DK}_all.deb" "/tmp/dkept/debs/libunbound8_${DK}_all.deb" >/tmp/dpkg.out 2>&1; then
		fail 'apt takes the older set without a pin: this round shows nothing about the pin'
	fi
	grep -q 'needs to be reinstalled' /tmp/dpkg.out || fail "apt refused for another reason: $(cat /tmp/dpkg.out)"
	# A fragment of the host pins what it holds above the put-back's pins. It is not read for that call.
	mkdir -p /etc/apt/preferences.d
	printf 'Package: unbound\nPin: version %s\nPin-Priority: 1002\n\nPackage: libunbound8\nPin: version %s\nPin-Priority: 1002\n' "$DU" "$DU" >/etc/apt/preferences.d/99-host
	run rollback --stage /tmp/dkept --before /tmp/rec15 || fail "the put-back to a set older than the host: $(cat /tmp/out)"
	rm -f /etc/apt/preferences.d/99-host
	eq "$(state unbound)" 'install installed ok' 'state of unbound after the put-back to an older set'
	eq "$(ver unbound)" "$DK" 'unbound after the put-back to an older set'
	eq "$(ver libunbound8)" "$DK" 'libunbound8 after the put-back to an older set'
	consistent 'after the put-back to an older set'

	# The cut falls in a package of the closure, which the put-back does not own: dpkg holds it to be
	# installed again at the version the kept set has, and apt accepts nothing until it has that file.
	CK=1.19.2-1ubuntu3.8
	CH=1.19.2-1ubuntu3.9
	mkclosureset() { # dir unbound-version closure-version [preinst]
		mkset "$1" "$2"
		mkdeb ctrlz-closure "$3"
		if [ -n "${4:-}" ]; then
			printf '#!/bin/sh\n%s\n' "$4" >/tmp/debbuild/ctrlz-closure/DEBIAN/preinst
			chmod 0755 /tmp/debbuild/ctrlz-closure/DEBIAN/preinst
			dpkg-deb --root-owner-group --build /tmp/debbuild/ctrlz-closure "/tmp/debs/ctrlz-closure_$3_all.deb" >/dev/null || fail 'dpkg-deb of the closure package'
		fi
		mkdeb unbound "$2" "Depends: libunbound8 (= $2), ctrlz-closure"
		cp /tmp/debs/*.deb "$1/debs/"
	}
	mkclosureset /tmp/ckept "$CK" 1
	mkclosureset /tmp/ccut "$CH" 2 "$HANG"
	PUTBACK=/tmp/ckept/debs
	run unbound --stage /tmp/ckept --before /tmp/rec16 || fail "install of the set with a closure package: $(cat /tmp/out)"
	rm -f /tmp/rec17
	cut_run sh "$A" unbound --stage /tmp/ccut --before /tmp/rec17
	[ "$(ver libunbound8)" = "$CH" ] || dpkg --unpack "/tmp/ccut/debs/libunbound8_${CH}_all.deb" >/tmp/dpkg.out 2>&1 || fail 'unpack of the new library'
	eq "$(state ctrlz-closure)" 'install half-installed reinstreq' 'the closure package after the cut'
	run rollback --stage /tmp/ckept --before /tmp/rec17 || fail "the put-back over a closure package to be installed again: $(cat /tmp/out)"
	eq "$(state ctrlz-closure)" 'install installed ok' 'state of the closure package after the put-back'
	eq "$(ver ctrlz-closure)" 1 'the closure package after the put-back'
	eq "$(ver unbound)" "$CK" 'unbound after the put-back over the closure package'
	eq "$(ver libunbound8)" "$CK" 'libunbound8 after the put-back over the closure package'
	consistent 'after the put-back over the closure package'
	[ ! -e /usr/sbin/policy-rc.d ] || fail 'policy-rc.d was left behind'
	echo "PASS $SCEN"
}

# p6-ops 9.6 (T-366, T-561): node.sh refuses a host whose resolver names the node or a node of
# the fleet, before the token directory is made or a byte is fetched, in every spelling of
# the address; it takes --fleet-dns-ips and still refuses every other option.
sc_resolver() {
	setup_host
	mkhub 3
	mkdir -p /run/systemd/resolve
	quiet='nameserver 127.0.0.53'
	i=0
	# line | fleet | file | text of the refusal
	while IFS='|' read -r line fleet file want; do
		i=$((i + 1))
		printf '%s\n' "$quiet" >/etc/resolv.conf
		printf '%s\n' "$quiet" >/run/systemd/resolve/resolv.conf
		printf '# generated\n%s\n' "$line" >"$file"
		rm -f /var/log/stub/fetch.log /var/log/stub/curl.args
		if [ -n "$fleet" ]; then
			run_install --fleet-dns-ips "$fleet" >/tmp/out 2>&1 && fail "case $i ($line): the install ran"
		else
			run_install >/tmp/out 2>&1 && fail "case $i ($line): the install ran"
		fi
		grep -q "$want" /tmp/out || fail "case $i ($line): no refusal with '$want': $(cat /tmp/out)"
		[ ! -e /var/log/stub/curl.args ] || fail "case $i ($line): curl was called"
		ls -d /run/ctrlz-install.* /var/tmp/ctrlz-install.* >/dev/null 2>&1 && fail "case $i ($line): a working directory was made"
		nothing_installed "resolver case $i"
	done <<'CASES'
nameserver 10.0.0.5||/etc/resolv.conf|an address of this node
nameserver 203.0.113.6||/run/systemd/resolve/resolv.conf|an address of this node
nameserver 198.51.100.7|198.51.100.7,203.0.113.9|/etc/resolv.conf|node of the fleet
nameserver 203.0.113.9|198.51.100.7,203.0.113.9|/run/systemd/resolve/resolv.conf|node of the fleet
nameserver 2001:DB8::1|2001:db8:0:0:0:0:0:1|/etc/resolv.conf|node of the fleet
nameserver ::ffff:198.51.100.7|198.51.100.7|/etc/resolv.conf|node of the fleet
nameserver 10.0.0.05||/etc/resolv.conf|can compare
CASES
	# Fleet entries that are not addresses, and an option that is not known.
	printf '%s\n' "$quiet" >/etc/resolv.conf
	rm -f /run/systemd/resolve/resolv.conf
	for bad in '198.51.100.7,,203.0.113.9' ',198.51.100.7' '198.51.100.7,' 'x.y' '198.51.100.7 203.0.113.9'; do
		run_install --fleet-dns-ips "$bad" >/tmp/out 2>&1 && fail "fleet list accepted: $bad"
		grep -q 'bad --fleet-dns-ips' /tmp/out || fail "no message for fleet list '$bad'"
	done
	run_install --no-such-option x >/tmp/out 2>&1 && fail 'an unknown option was accepted'
	grep -q 'unknown option' /tmp/out || fail 'no message for the unknown option'
	[ ! -e /var/log/stub/curl.args ] || fail 'curl was called for a refused option'
	nothing_installed 'refused options'
	# A host with another resolver, and a fleet list, installs.
	printf 'nameserver 9.9.9.9\n' >/etc/resolv.conf
	run_install --fleet-dns-ips 198.51.100.7,203.0.113.9 >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'a good host with --fleet-dns-ips was refused'
	}
	eq "$(cat /etc/ctrlz/versions/node)" 3 'installed version'
	echo "PASS $SCEN"
}

# p6-ops 9.6: after a good install, and only then, the host's own downloads are turned off.
sc_host_downloads() {
	setup_host
	mkhub 3
	for u in apt-daily.timer apt-daily.service apt-daily-upgrade.timer apt-daily-upgrade.service motd-news.timer motd-news.service esm-cache.service apt-news.service update-notifier-motd.timer update-notifier-motd.service fwupd-refresh.service update-notifier-download.timer update-notifier-download.service; do
		: >"/lib/systemd/system/$u"
	done
	rm -f /lib/systemd/system/fwupd-refresh.timer /etc/systemd/system/fwupd-refresh.timer
	cat >/usr/local/bin/snap <<'SNAP'
#!/bin/sh
mkdir -p /var/log/stub
echo "snap $*" >>/var/log/stub/calls.log
[ ! -e /stubcfg/snap-fail ]
SNAP
	chmod 0755 /usr/local/bin/snap
	# A refused install turns nothing off.
	ROOTSHA_GOOD=$ROOTSHA
	ROOTSHA=$(printf x | sha256sum | cut -d' ' -f1)
	run_install >/tmp/out 2>&1 && fail 'install ran with a wrong --root'
	ROOTSHA=$ROOTSHA_GOOD
	grep -qE '^(systemctl mask|snap)' /var/log/stub/calls.log 2>/dev/null && fail 'a download was turned off by a refused install'
	# An install that passes the checks and whose apply.sh fails (apt ends in an error) turns
	# nothing off either, and its exit code is not 0.
	: >/stubcfg/fail-apt-after
	: >/var/log/stub/calls.log
	if run_install >/tmp/out 2>&1; then fail 'the install passed with a failing apt'; fi
	# apply.sh masks the distribution Unbound before apt runs, so only the step's own forms count.
	grep -qE '^(systemctl mask --now|snap)' /var/log/stub/calls.log && fail 'a download was turned off after a failed apply.sh'
	rm -f /stubcfg/fail-apt-after
	# A good install does, for the units the host has.
	run_install >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'install exited non-zero'
	}
	no_leak 'install with the downloads step'
	for u in apt-daily.timer apt-daily.service apt-daily-upgrade.timer apt-daily-upgrade.service motd-news.timer motd-news.service esm-cache.service apt-news.service update-notifier-motd.timer update-notifier-motd.service fwupd-refresh.service update-notifier-download.timer update-notifier-download.service; do
		grep -qxF "systemctl mask --now $u" /var/log/stub/calls.log || fail "$u was not turned off"
	done
	grep -q 'mask --now fwupd-refresh.timer' /var/log/stub/calls.log && fail 'a unit the host does not have was masked'
	grep -qxF 'snap refresh --hold' /var/log/stub/calls.log || fail 'snap refresh was not held'
	# The step comes after the units were started, not before.
	r=$(grep -n '^systemctl restart ctrlz-agent' /var/log/stub/calls.log | head -1 | cut -d: -f1)
	m=$(grep -n '^systemctl mask --now apt-daily.timer' /var/log/stub/calls.log | head -1 | cut -d: -f1)
	[ -n "$r" ] && [ -n "$m" ] && [ "$r" -lt "$m" ] || fail 'the downloads were turned off before the install'
	# A download that cannot be turned off is named, the exit is not 0, and the node stays installed.
	: >/stubcfg/snap-fail
	if run_install >/tmp/out 2>&1; then fail 'a failed snap hold was reported as success'; fi
	grep -q 'snap-refresh-hold' /tmp/out || fail "the failure is not named: $(cat /tmp/out)"
	eq "$(cat /etc/ctrlz/versions/node)" 3 'the node after a failed hold'
	echo "PASS $SCEN"
}

# --- the node's own upgrade (p7-admin-ops 10.3) --------------------------------------------
# The root unit behind ctrlz-upgrade.path, run as `upgradeshim unit`: the real request reading, lock,
# ctrlz-verify, apply.sh and rollback; only systemd's answers and the SOA are scripted, from /stubcfg.

# unit_host: an installed node at version 3.
unit_host() {
	setup_host
	mkhub 3
	run_install >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'install'
	}
	check_layout
}

# stage_bundle VERSION [UNBOUND]: the bundle as the agent leaves it after it fetched and verified it.
stage_bundle() {
	mkhub "$1" "$W/bin/verify-lab" "${2:-1.19.2-1ubuntu3.1}"
	mkdir -p /var/lib/ctrlz/bundles/node
	rm -rf "/var/lib/ctrlz/bundles/node/$1"
	cp -r "/hub/install/bundle/$1" "/var/lib/ctrlz/bundles/node/$1"
	chown -R ctrlz-agent:ctrlz /var/lib/ctrlz/bundles
}

# ask VERSION: the agent's request, in the form it writes it.
ask() {
	rm -rf /var/lib/ctrlz/upgrade/request
	printf 'node %s\n' "$1" >/var/lib/ctrlz/upgrade/request
	chown ctrlz-agent:ctrlz /var/lib/ctrlz/upgrade/request
	chmod 0600 /var/lib/ctrlz/upgrade/request
}

# result_is TARGET STATE ERROR: what the unit left for the agent in result.json.
result_is() {
	r=$(cat /var/lib/ctrlz-upgrade/result.json)
	case $r in *"\"target\":$1,"*) ;; *) fail "result.json: target is not $1: $r" ;; esac
	case $r in *"\"state\":\"$2\""*) ;; *) fail "result.json: state is not $2: $r" ;; esac
	if [ -n "$3" ]; then
		case $r in *"\"error\":\"$3\""*) ;; *) fail "result.json: error is not $3: $r" ;; esac
	else
		case $r in *'"error"'*) fail "result.json: an error where none is expected: $r" ;; esac
	fi
}

versions_are() { # floor running
	eq "$(cat /etc/ctrlz/versions/node)" "$1" 'the floor (versions/node)'
	eq "$(cat /etc/ctrlz/versions/node.running)" "$2" 'the running version (versions/node.running)'
}

sc_unit_upgrade() {
	unit_host
	grep -q '^systemctl enable ctrlz-upgrade.path' /var/log/stub/calls.log || fail 'the path unit was not enabled by the install'
	grep -q '^systemctl restart ctrlz-upgrade.path' /var/log/stub/calls.log || fail 'the path unit was not started by the install'
	versions_are 3 3
	stage_bundle 4 1.20.0-1
	before=$(cat /usr/local/bin/ctrlz-node)
	ask 4
	"$W/bin/upgradeshim" unit >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'the unit did not end well'
	}
	[ "$(cat /usr/local/bin/ctrlz-node)" != "$before" ] || fail 'the binary did not change'
	result_is 4 ok ''
	versions_are 4 4
	[ ! -e /var/lib/ctrlz/upgrade/request ] || fail 'the request was left behind'
	for kv in 3 4; do
		[ -f "/var/lib/ctrlz-upgrade/node/$kv/manifest.json" ] || fail "no kept copy of bundle $kv"
	done
	for kv in 3 4; do
		/usr/local/sbin/ctrlz-verify kept --dir "/var/lib/ctrlz-upgrade/node/$kv" --version "$kv" >/tmp/out 2>&1 || {
			cat /tmp/out
			fail "ctrlz-verify kept refused the copy of bundle $kv"
		}
	done
	[ ! -e /var/lib/ctrlz-upgrade/inflight ] || fail 'the note of the run was left behind'
	eq "$(mode_of /var/lib/ctrlz-upgrade/result.json)" 644 'mode of result.json'
	eq "$(mode_of /var/lib/ctrlz-upgrade/starts)" 600 'mode of the start count'
	check_layout
	no_leak unit-upgrade

	# What the agent may and may not do: write its request, read the result, and nothing of root's.
	su -s /bin/sh ctrlz-agent -c 'cat /var/lib/ctrlz-upgrade/result.json' >/dev/null || fail 'the agent cannot read result.json'
	su -s /bin/sh ctrlz-agent -c 'ls /var/lib/ctrlz-upgrade' >/dev/null 2>&1 && fail 'the agent can list the upgrade directory'
	su -s /bin/sh ctrlz-agent -c 'ls /var/lib/ctrlz-upgrade/node' >/dev/null 2>&1 && fail 'the agent can list the kept copies'
	su -s /bin/sh ctrlz-agent -c 'echo x >/var/lib/ctrlz-upgrade/x' >/dev/null 2>&1 && fail 'the agent can write in the upgrade directory'
	su -s /bin/sh ctrlz-agent -c 'echo x >/var/lib/ctrlz-upgrade/result.json' >/dev/null 2>&1 && fail 'the agent can rewrite result.json'
	su -s /bin/sh ctrlz-agent -c 'printf "node 9\n" >/var/lib/ctrlz/upgrade/request' || fail 'the agent cannot write its request'
	rm -f /var/lib/ctrlz/upgrade/request
	su -s /bin/sh ctrlz-dns -c 'ls /var/lib/ctrlz/upgrade' >/dev/null 2>&1 && fail 'dns can read the request directory'
	su -s /bin/sh ctrlz-proxy -c 'ls /var/lib/ctrlz-upgrade' >/dev/null 2>&1 && fail 'the proxy can read the upgrade directory'
	echo "PASS $SCEN"
}

# check-policy, which an upgrade asks of a staged build before it installs it (p7-admin-ops 10.3): it leaves
# root for the agent's account and no other, and a build that cannot read the policy is not installed.
sc_unit_policy() {
	unit_host
	# The real binary, as root: it leaves root for the owner of the image directory and then finds
	# no image, which judges nothing.
	"$W/bin/ctrlz-node" check-policy >/tmp/out 2>&1
	eq $? 1 'check-policy with no image'
	grep -q 'the current image does not open' /tmp/out || fail "check-policy did not get past leaving root: $(cat /tmp/out)"
	# The agent owns the parent of the image directory, so it can put something else in its place.
	# Root becomes no account for that: a link to another account's directory, or such a directory.
	mv /var/lib/ctrlz/image /var/lib/ctrlz/image.kept
	install -d -o ctrlz-dns -g ctrlz /tmp/others-dir
	ln -s /tmp/others-dir /var/lib/ctrlz/image
	"$W/bin/ctrlz-node" check-policy >/tmp/out 2>&1
	eq $? 1 'check-policy with a link for an image directory'
	grep -q "not a directory of the agent's account" /tmp/out || fail "check-policy followed the link: $(cat /tmp/out)"
	rm /var/lib/ctrlz/image
	install -d -o ctrlz-dns -g ctrlz /var/lib/ctrlz/image
	"$W/bin/ctrlz-node" check-policy >/tmp/out 2>&1
	eq $? 1 'check-policy with the image directory of another account'
	grep -q "not a directory of the agent's account" /tmp/out || fail "check-policy took another account: $(cat /tmp/out)"
	rmdir /var/lib/ctrlz/image
	mv /var/lib/ctrlz/image.kept /var/lib/ctrlz/image
	# A staged build that refuses a part of the policy the installed one reads is not installed.
	NODE_REFUSES='blob 1111' stage_bundle 4 1.20.0-1
	before=$(cat /usr/local/bin/ctrlz-node)
	ask 4
	"$W/bin/upgradeshim" unit >/tmp/out 2>&1 && fail 'a build that cannot read the policy was installed'
	eq "$(cat /usr/local/bin/ctrlz-node)" "$before" 'the binary changed'
	result_is 4 refused policy
	versions_are 3 3
	[ ! -e /var/lib/ctrlz-upgrade/inflight ] || fail 'the note of the run was left behind'
	grep -q 1111 /var/lib/ctrlz-upgrade/result.json /tmp/out && fail 'the refusal names a profile'
	no_leak unit-policy
	echo "PASS $SCEN"
}

# Everything an agent could put in the request directory that is not the one exact request: the unit reads
# none of it as a request, removes it, and says so. Then the limit of ten starts an hour.
sc_unit_refusals() {
	unit_host
	R=/var/lib/ctrlz/upgrade
	sha256sum /etc/shadow >/tmp/shadow.before
	for kind in link fifo dir big garbage old; do
		rm -rf "$R/request"
		case $kind in
		link) ln -s /etc/shadow "$R/request" ;;
		fifo) mkfifo "$R/request" ;;
		dir)
			mkdir -p "$R/request/sub"
			: >"$R/request/sub/f"
			;;
		big) head -c 1048576 /dev/zero | tr '\0' 'a' >"$R/request" ;;
		garbage) printf 'node 04\n' >"$R/request" ;;
		old) printf 'node 3\n' >"$R/request" ;;
		esac
		"$W/bin/upgradeshim" unit >/tmp/out 2>&1 && fail "$kind: the unit took it as a request"
		[ ! -e "$R/request" ] && [ ! -L "$R/request" ] || fail "$kind: the request was left in place and would start the unit again"
		case $kind in
		old) result_is 3 refused not_above ;;
		*) result_is 0 refused bad_request ;;
		esac
		versions_are 3 3
	done
	sha256sum -c /tmp/shadow.before >/dev/null 2>&1 || fail 'a link in the request directory made the unit touch another file'
	# Six starts so far. Four more are within the limit and the next one is not.
	for i in 1 2 3 4; do
		ask 3
		"$W/bin/upgradeshim" unit >/tmp/out 2>&1
		result_is 3 refused not_above
	done
	ask 3
	"$W/bin/upgradeshim" unit >/tmp/out 2>&1 && fail 'the eleventh start in an hour ran'
	result_is 3 refused rate_limit
	# A start with no request at all (the path unit fired for a file a previous run took) is nothing.
	rm -f "$R/request"
	"$W/bin/upgradeshim" unit >/tmp/out 2>&1 || fail 'a start with no request failed'
	result_is 3 refused rate_limit
	versions_are 3 3
	echo "PASS $SCEN"
}

# A unit of the node failed by itself on the new build: back to the kept copy, the version listed as failed,
# the floor where it was; asking for it again is refused; a later version installs.
sc_unit_rollback() {
	unit_host
	stage_bundle 4 1.20.0-1
	node3=$(cat /usr/local/bin/ctrlz-node)
	: >/stubcfg/unit-fail.ctrlz-dns.service
	ask 4
	"$W/bin/upgradeshim" unit >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'a rollback is a good end for the unit'
	}
	result_is 4 rolled_back unit_failed
	versions_are 4 3
	eq "$(cat /etc/ctrlz/versions/node.failed)" 4 'the failed list'
	eq "$(cat /usr/local/bin/ctrlz-node)" "$node3" 'the binary after the rollback'
	[ ! -e /var/lib/ctrlz-upgrade/node/4 ] || fail 'the kept copy of the version that was left stayed'
	[ -d /var/lib/ctrlz-upgrade/node/3 ] || fail 'the kept copy of the version that runs went'
	[ -e /var/lib/ctrlz/keys/enroll.token ] || fail 'a rollback removed the keys of the host'
	check_layout
	# The same version again: refused, and the bundle is not touched.
	rm -f /stubcfg/unit-fail.ctrlz-dns.service
	ask 4
	"$W/bin/upgradeshim" unit >/tmp/out 2>&1 && fail 'a version that was rolled back was installed again'
	result_is 4 refused failed_before
	versions_are 4 3
	# A later version is above the running one and not below the floor: it installs and lifts the floor.
	stage_bundle 5 1.21.0-1
	ask 5
	"$W/bin/upgradeshim" unit >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'a later version after a rollback'
	}
	result_is 5 ok ''
	versions_are 5 5
	echo "PASS $SCEN"
}

# The verdicts that are not a rollback by a failed unit: a node that does not serve is rolled back and the
# version is not listed; an agent that is not on the new binary, or a zone that does not answer, keeps the
# build and reports FAILED.
sc_unit_verdicts() {
	unit_host
	stage_bundle 4 1.20.0-1
	: >/stubcfg/unit-down.ctrlz-dns.service
	ask 4
	"$W/bin/upgradeshim" unit >/tmp/out 2>&1 || fail 'a node that does not serve is rolled back, which ends well'
	result_is 4 rolled_back not_serving
	versions_are 4 3
	[ ! -s /etc/ctrlz/versions/node.failed ] || fail 'a version was listed as failed for a node that merely did not answer'
	rm -f /stubcfg/unit-down.ctrlz-dns.service

	# The same version may be asked for again: it was not the unit's own failure.
	: >/stubcfg/old.200
	stage_bundle 4 1.20.0-1
	ask 4
	"$W/bin/upgradeshim" unit >/tmp/out 2>&1 && fail 'an agent on the old binary ended well'
	result_is 4 failed agent
	versions_are 4 4
	rm -f /stubcfg/old.200

	stage_bundle 5 1.21.0-1
	: >/stubcfg/soa-fail
	ask 5
	"$W/bin/upgradeshim" unit >/tmp/out 2>&1 && fail 'a zone that does not answer ended well'
	result_is 5 failed soa
	versions_are 5 5
	echo "PASS $SCEN"
}

# `sudo ctrlz-node rollback` by hand, and what the kept copies are held to.
sc_unit_manual_rollback() {
	unit_host
	stage_bundle 4 1.20.0-1
	# The copy of 3 as an apply.sh from before P7 left it: the scratch file of the staging directory is in it.
	# The upgrade that makes 3 the way back must clean it, or the first rollback is refused as kept_copy.
	echo old >/var/lib/ctrlz-upgrade/node/3/chrony.conf.prev
	ask 4
	"$W/bin/upgradeshim" unit >/tmp/out 2>&1 || fail 'the upgrade'
	node4=$(cat /usr/local/bin/ctrlz-node)
	[ ! -e /var/lib/ctrlz-upgrade/node/3/chrony.conf.prev ] || fail "the upgrade left the scratch file of an old apply.sh in the copy that is the way back"
	/usr/local/sbin/ctrlz-verify kept --dir /var/lib/ctrlz-upgrade/node/3 --version 3 >/dev/null 2>&1 || fail "ctrlz-verify kept refused the copy of 3 that an old apply.sh made"

	# A kept copy that was changed after it was kept is not installed.
	cp -p /var/lib/ctrlz-upgrade/node/3/bin/ctrlz-node /tmp/node3.kept
	printf 'evil' >>/var/lib/ctrlz-upgrade/node/3/bin/ctrlz-node
	/usr/local/sbin/ctrlz-verify kept --dir /var/lib/ctrlz-upgrade/node/3 --version 3 >/dev/null 2>&1 && fail 'ctrlz-verify kept took a changed copy'
	"$W/bin/upgradeshim" rollback >/tmp/out 2>&1 && fail 'a rollback to a changed copy ran'
	eq "$(cat /usr/local/bin/ctrlz-node)" "$node4" 'the binary after a refused rollback'
	versions_are 4 4
	cp -p /tmp/node3.kept /var/lib/ctrlz-upgrade/node/3/bin/ctrlz-node
	/usr/local/sbin/ctrlz-verify kept --dir /var/lib/ctrlz-upgrade/node/3 --version 3 >/dev/null 2>&1 || fail 'ctrlz-verify kept refused a good copy'
	# A copy that the agent could write is not trusted either.
	chmod 0770 /var/lib/ctrlz-upgrade/node/3
	/usr/local/sbin/ctrlz-verify kept --dir /var/lib/ctrlz-upgrade/node/3 --version 3 >/dev/null 2>&1 && fail 'ctrlz-verify kept took a group-writable copy'
	chmod 0700 /var/lib/ctrlz-upgrade/node/3

	"$W/bin/upgradeshim" rollback >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'the rollback'
	}
	versions_are 4 3
	eq "$(cat /etc/ctrlz/versions/node.failed)" 4 'the failed list after a manual rollback'
	result_is 4 rolled_back manual
	[ ! -e /var/lib/ctrlz-upgrade/node/4 ] || fail 'the kept copy of the version that was left stayed'
	check_layout
	# A second one has nothing to go back to.
	"$W/bin/upgradeshim" rollback >/tmp/out 2>&1 && fail 'a second rollback ran'
	versions_are 4 3
	echo "PASS $SCEN"
}

# A run of the unit that was cut after apply.sh finished and before the watch ended: the next start of the
# unit, with no request, judges the build and takes it back (p7-admin-ops 10.3.1, the note `inflight`).
sc_unit_resume() {
	unit_host
	stage_bundle 4 1.20.0-1
	node3=$(cat /usr/local/bin/ctrlz-node)
	ask 4
	"$W/bin/upgradeshim" unit >/tmp/out 2>&1 || fail 'the upgrade'
	versions_are 4 4
	# The power went after node.running was written: the note says the run was in its watch.
	printf 'apply 3 4 0 -\n' >/var/lib/ctrlz-upgrade/inflight
	chmod 0600 /var/lib/ctrlz-upgrade/inflight
	# The first run ended OK and wrote that, and a build that was reported is not judged again (that is
	# what the unit does for a cut between the last result and the removal of the note). A cut in the
	# watch left result.json at "running", so that is what the scenario must put back.
	printf '{"target":4,"state":"running","at":1}\n' >/var/lib/ctrlz-upgrade/result.json
	chmod 0644 /var/lib/ctrlz-upgrade/result.json
	: >/stubcfg/unit-fail.ctrlz-dns.service
	rm -f /var/lib/ctrlz/upgrade/request
	"$W/bin/upgradeshim" unit >/tmp/out 2>&1 || {
		cat /tmp/out
		fail 'the resumed run did not end in a rollback'
	}
	result_is 4 rolled_back unit_failed
	versions_are 4 3
	eq "$(cat /etc/ctrlz/versions/node.failed)" 4 'the failed list'
	eq "$(cat /usr/local/bin/ctrlz-node)" "$node3" 'the binary after the resumed rollback'
	[ ! -e /var/lib/ctrlz-upgrade/inflight ] || fail 'the note was left after the end'
	check_layout
	# Nothing is left to do: a start with no note and no request changes nothing.
	rm -f /stubcfg/unit-fail.ctrlz-dns.service
	"$W/bin/upgradeshim" unit >/tmp/out 2>&1 || fail 'a start with nothing to resume failed'
	versions_are 4 3
	echo "PASS $SCEN"
}

# --- `ctrlz-node upgrade os` (p6-ops 7.3) -----------------------------------------------
#
# The real command, the real verifier, real apt and real dpkg: apt-get is not stubbed here. The
# packages are stand-ins built with dpkg-deb. systemctl is the recording stub, so that a restart
# would be seen; the upgrade must leave every service alone.
#
# The helpers keep their values in names of their own: a scenario holds the directory of a set in d
# and calls them between its uses.

# sim_ways OPTIONS FILE...: apt's simulation of each call apply-debs.sh could have made with these
# files, so that one failed run decides between them: the files alone, with --fix-broken, with the
# first of them also named, and that with --reinstall.
sim_ways() {
	way_opts=$1
	shift
	[ $# -gt 0 ] || return 0
	way_name=$(dpkg-deb -f "$1" Package)=$(dpkg-deb -f "$1" Version)
	for way in '' --fix-broken "$way_name" "--reinstall $way_name"; do
		echo "----- apt-get -s install $way $way_opts $*"
		# shellcheck disable=SC2086
		/usr/bin/apt-get -s -y --no-install-recommends --allow-downgrades -o Dir::Etc::sourcelist=/dev/null \
			-o Dir::Etc::sourceparts=/dev/null -o Debug::pkgProblemResolver=true $way_opts install $way "$@" 2>&1
	done
}

# os_diag prints all that tells why apt or dpkg did something else than a scenario expected. The job
# that runs these is the only place with a real apt, so one failed run must be enough to read.
os_diag() {
	echo '----- the output of the last command'
	cat /tmp/out
	echo '----- the whole output of apt and dpkg that the script kept'
	cat /var/log/ctrlz-apt-os.log
	echo '----- the last command run by hand'
	cat /tmp/dpkg.out /tmp/repair.out
	echo '----- dpkg states (want status flag package version)'
	dpkg-query -W -f='${db:Status-Want} ${db:Status-Status} ${db:Status-Eflag} ${Package} ${Version}\n'
	echo '----- dpkg journal and audit'
	ls -l /var/lib/dpkg/updates
	dpkg --audit
	echo '----- the end of dpkg.log'
	tail -n 60 /var/log/dpkg.log
	echo '----- apt-get check'
	apt-get check
	if [ -n "$LAST_SET" ]; then
		sim_ways '' "$LAST_SET"/*.deb
		# What the script hands to apt is about the files newer than what dpkg records.
		newer=
		for f in "$LAST_SET"/*.deb; do
			! dpkg --compare-versions "$(dpkg-query -W -f='${Version}' "$(dpkg-deb -f "$f" Package)" 2>/dev/null)" lt-nl "$(dpkg-deb -f "$f" Version)" || newer="$newer $f"
		done
		# shellcheck disable=SC2086
		sim_ways '' $newer
	fi
}

# putback_diag: what tells why a put-back to the set in $PUTBACK failed, with and without the pin.
putback_diag() {
	echo '----- the output of the last command'
	cat /tmp/out /var/log/ctrlz-apt-rollback.log
	echo '----- dpkg states and apt-get check'
	dpkg-query -W -f='${db:Status-Status} ${db:Status-Eflag} ${Package} ${Version}\n' unbound libunbound8 dns-root-data
	/usr/bin/apt-get check
	: >/tmp/pins
	handed=
	for f in "$PUTBACK"/*.deb; do
		p=$(dpkg-deb -f "$f" Package)
		v=$(dpkg-deb -f "$f" Version)
		[ "$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$p" 2>/dev/null)" != "installed $v" ] || continue
		handed="$handed $f"
		printf 'Package: %s\nPin: version %s\nPin-Priority: 1001\n\n' "$p" "$v" >>/tmp/pins
	done
	# shellcheck disable=SC2086
	sim_ways '' $handed
	# shellcheck disable=SC2086
	sim_ways '-o Dir::Etc::Preferences=/tmp/pins -o Dir::Etc::PreferencesParts=/dev/null' $handed
}

os_setup() {
	cp "$W/sh/stub.sh" /usr/local/bin/systemctl
	chmod 0755 /usr/local/bin/systemctl
	mkdir -p /stubcfg /var/log/stub /etc/ctrlz/versions /tmp/debs /tmp/host
	rm -f /usr/sbin/policy-rc.d
	cp "$W/bin/verify-lab" /usr/local/sbin/ctrlz-verify
	chmod 0755 /usr/local/sbin/ctrlz-verify
	cp "$W/lab/root.json" /etc/ctrlz/root.json
	BUILT=
	LAST_SET=
	fail() {
		echo "FAIL $SCEN: $*" >&2
		os_diag >&2 2>&1
		exit 1
	}
}

# osdeb DIR NAME VERSION [CONTROL_FIELDS] [SCRIPT_NAME SCRIPT_BODY]: a package in DIR. One built for
# a set (any DIR but the host's) is noted, and os_set holds the set to it.
osdeb() {
	mkdeb "$2" "$3" "${4:-}"
	if [ -n "${5:-}" ]; then
		printf '#!/bin/sh\n%s\n' "$6" >"/tmp/debbuild/$2/DEBIAN/$5"
		chmod 0755 "/tmp/debbuild/$2/DEBIAN/$5"
		dpkg-deb --root-owner-group --build "/tmp/debbuild/$2" "/tmp/debs/$2_$3_all.deb" >/dev/null || fail "dpkg-deb $2"
	fi
	mkdir -p "$1"
	mv "/tmp/debs/$2_$3_all.deb" "$1/" || fail "the package $2 $3 did not reach $1"
	[ "$1" = /tmp/host ] || BUILT="$BUILT $2_$3_all.deb"
}
# on_host FILE...: what the host has before the upgrade.
on_host() {
	dpkg -i "$@" >/tmp/dpkg.out 2>&1 || fail 'the host packages did not install'
}
# os_dir N prints where the packages of set N go; os_set N signs what was put there, as the agent
# would hold it after a fetch. A set that lacks a package the scenario built for it would test
# something else than the scenario says, so that fails here.
os_dir() { echo "/var/lib/ctrlz/bundles/os_debs/$1/debs"; }
os_set() {
	set_root=/var/lib/ctrlz/bundles/os_debs/$1
	[ -n "$BUILT" ] || fail "set $1: nothing was built for it"
	for built in $BUILT; do
		[ -f "$set_root/debs/$built" ] || fail "set $1 lacks $built, which was built for it"
	done
	BUILT=
	LAST_SET=$set_root/debs
	cp "$W/packaging/install/apply-debs.sh" "$set_root/apply-debs.sh"
	ls "$set_root/debs" >"$set_root/packages.txt"
	"$W/bin/upgradeshim" sign-os "$set_root" "$1" "$W/lab/root-1.seed" "$W/lab/root-2.seed" || fail "the set $1 was not signed"
}
# after_upgrade: what every run of the command leaves alone.
after_upgrade() {
	grep -qE '^systemctl (restart|stop|start|try-restart|reload)' /var/log/stub/calls.log 2>/dev/null && fail "the upgrade touched a service: $(cat /var/log/stub/calls.log)"
	[ ! -e /usr/sbin/policy-rc.d ] || fail 'a policy-rc.d was left behind'
	return 0
}
# upgrade_os N WANT_CODE [--repair]: the command; its output is in /tmp/out.
upgrade_os() {
	up_set=$1
	up_want=$2
	shift 2
	up_rc=0
	"$W/bin/ctrlz-node" upgrade os "$up_set" "$@" >/tmp/out 2>&1 || up_rc=$?
	[ "$up_rc" = "$up_want" ] || fail "upgrade os $up_set $* ended with $up_rc, want $up_want"
	after_upgrade
}
# refused N CODES WHAT [--repair]: upgrade os N ends with one of CODES ("1|12") and records nothing
# new. Where two are given, which one is apt's choice of how to say that the set does not fit.
refused() {
	no_set=$1
	no_codes=$2
	no_what=$3
	shift 3
	no_prev=$(cat /etc/ctrlz/versions/os_debs 2>/dev/null)
	no_rc=0
	"$W/bin/ctrlz-node" upgrade os "$no_set" "$@" >/tmp/out 2>&1 || no_rc=$?
	case "|$no_codes|" in *"|$no_rc|"*) ;; *) fail "$no_what: upgrade os $no_set $* ended with $no_rc, want $no_codes" ;; esac
	recorded "$no_prev" "$no_what: a version was recorded"
	after_upgrade
}
says() { grep -qF -- "$1" /tmp/out || fail "the output lacks '$1'"; }
# repair_named N: the run before named the command that repairs.
repair_named() { says "sudo ctrlz-node upgrade os $1 --repair"; }
# run_printed runs exactly the commands the script printed, in their order, as an operator would.
run_printed() {
	sed -n 's/^ctrlz-install:   sudo //p' /tmp/out >/tmp/repair.sh
	[ -s /tmp/repair.sh ] || fail 'no command was printed'
	sh -e /tmp/repair.sh >/tmp/repair.out 2>&1 || fail "a printed command failed: $(cat /tmp/repair.sh)"
}
pkgs() { dpkg-query -W -f='${Package} ${db:Status-Status} ${Version}\n' | sort; }
# state PKG prints "want status flag".
state() { dpkg-query -W -f='${db:Status-Want} ${db:Status-Status} ${db:Status-Eflag}' "$1" 2>/dev/null; }
# hold_dpkg_lock SECONDS holds dpkg's frontend lock the way apt does, in the background.
hold_dpkg_lock() {
	perl -e 'use Fcntl; open(F, ">>", "/var/lib/dpkg/lock-frontend") or die; my $l = pack("ssx4qqix4", F_WRLCK, 0, 0, 0, 0); fcntl(F, F_SETLK, $l) or die "lock: $!"; sleep $ARGV[0]' "$1" &
	holder=$!
	sleep 1
}
# no_commands: the output asks the operator to run no command of the script.
no_commands() { ! grep -q '^ctrlz-install:   sudo ' /tmp/out || fail "$1: a command was printed"; }
at() { eq "$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$1" 2>/dev/null)" "installed $2" "${3:-$1}"; }
recorded() { eq "$(cat /etc/ctrlz/versions/os_debs 2>/dev/null)" "$1" "${2:-the recorded version of the set}"; }

# A good set: what is installed and older is upgraded, with its maintainer script, and nothing else:
# not an equal one, not one the host has newer (said, and no failure), not one the host lacks.
sc_os_good() {
	os_setup
	for p in foo libfoo same; do osdeb /tmp/host "$p" 1; done
	osdeb /tmp/host ahead 3
	on_host /tmp/host/*.deb
	d=$(os_dir 5)
	# The script's own TERM must reach its children: a signal the run ignores would be inherited, and
	# the sleep would go on for its 30 s.
	osdeb "$d" foo 2 'Depends: libfoo (= 2)' postinst 's=$(date +%s); sleep 30 & c=$!; kill -TERM $c; wait $c; [ $(($(date +%s) - s)) -lt 15 ] || { echo "TERM was ignored"; exit 1; }; touch /var/run/reboot-required'
	osdeb "$d" libfoo 2
	osdeb "$d" same 1
	osdeb "$d" ahead 2
	osdeb "$d" absent 2
	os_set 5
	# On a host that is whole, --repair is a normal run.
	upgrade_os 5 0 --repair
	at foo 2
	at libfoo 2
	at same 1
	at ahead 3 'the newer package of the host'
	eq "$(dpkg-query -W -f='${db:Status-Status}' absent 2>/dev/null)" '' 'a package the host did not have'
	recorded 5
	says 'newer than the set'
	says 'reboot_required'
	[ -z "$(ls -A /var/lib/ctrlz-upgrade/os)" ] || fail 'a set that was installed is still kept'
	upgrade_os 5 1
	says 'is not above the installed version'
	echo "PASS $SCEN"
}

# A postinst that fails: the code of its own, no success, and the script's reason kept although much
# follows it; the second run without --repair changes nothing (the half-configured package reads as
# not installed, so the set would have "nothing to install"); it waits for another apt before it
# touches the kept copy, and a copy that does not verify leaves the kept one alone; --repair while the
# script still fails records nothing; after the cause is gone the same version goes through. Then a
# package whose script is broken for good, replaced by a newer set in which it needs a sibling at
# exactly its new version.
sc_os_postinst() {
	os_setup
	osdeb /tmp/host foo 1
	osdeb /tmp/host bar 1
	osdeb /tmp/host libfoo 1
	on_host /tmp/host/*.deb
	d=$(os_dir 5)
	osdeb "$d" foo 2 '' postinst '[ ! -e /tmp/broken ] || { echo "foo: its database does not answer"; i=0; while [ $i -lt 60 ]; do echo "foo: cleaning up $i"; i=$((i + 1)); done; exit 1; }'
	osdeb "$d" bar 2
	os_set 5
	: >/tmp/broken
	upgrade_os 5 14
	says 'the postinst script of foo failed'
	says '/var/log/ctrlz-apt-os.log'
	grep -qF 'foo: its database does not answer' /var/log/ctrlz-apt-os.log || fail 'the kept output lacks the reason'
	eq "$(stat -c '%a %U' /var/log/ctrlz-apt-os.log)" '600 root' 'the kept output of apt'
	says 'run this upgrade again with --repair'
	repair_named 5
	recorded '' 'a failed run recorded a version'
	eq "$(dpkg-query -W -f='${db:Status-Status}' foo)" half-configured 'foo after the failed script'

	# While another apt or dpkg runs, the kept copy is not replaced: an earlier run's apt can be
	# reading it.
	kept=/var/lib/ctrlz-upgrade/os/5
	ino=$(stat -c %i "$kept")
	pkgs >/tmp/before
	hold_dpkg_lock 10
	"$W/bin/ctrlz-node" upgrade os 5 >/tmp/out 2>&1 &
	run=$!
	sleep 5
	eq "$(stat -c %i "$kept")" "$ino" 'the kept copy was replaced while the package lock was held'
	rc=0
	wait "$run" || rc=$?
	wait "$holder" 2>/dev/null
	eq "$rc" 10 'the run that waited for the package lock'
	[ "$(stat -c %i "$kept")" != "$ino" ] || fail 'the verified copy did not take the place of the kept one'
	says 'dpkg was interrupted before this run'
	repair_named 5
	no_commands 'a run without --repair'
	recorded '' 'the second run without --repair recorded a version'
	pkgs >/tmp/after
	cmp -s /tmp/before /tmp/after || fail 'a run without --repair changed a package'

	# The agent's copy changed after the first run: the kept files stay as they were. The last byte has
	# its lowest bit turned, so it differs whatever it was.
	sha256sum "$kept"/apply-debs.sh "$kept"/debs/* >/tmp/kept.sha
	f=$(os_dir 5)/bar_2_all.deb
	cp "$f" /tmp/bar.orig
	last=$(tail -c 1 "$f" | od -An -tu1 | tr -d ' ')
	printf '%b' "\\0$(printf '%o' $((last ^ 1)))" | dd of="$f" bs=1 seek=$(($(stat -c %s "$f") - 1)) conv=notrunc 2>/dev/null
	cmp -s "$f" /tmp/bar.orig && fail 'the file was not changed'
	upgrade_os 5 1
	says 'did not verify'
	sha256sum -c /tmp/kept.sha >/dev/null || fail 'a bundle that does not verify changed the kept copy'
	eq "$(ls -A /var/lib/ctrlz-upgrade/os)" 5 'what is kept'
	cp /tmp/bar.orig "$f"

	# The script still fails: nothing of the set goes in on top of it.
	upgrade_os 5 14 --repair
	says 'the postinst script of foo failed'
	says 'no newer version of foo'
	grep -qF 'foo: its database does not answer' /var/log/ctrlz-apt-os.log || fail 'the reason of the repair run was not kept'
	eq "$(dpkg-query -W -f='${db:Status-Status}' foo)" half-configured 'foo after a repair whose script failed'
	recorded '' 'a repair that failed recorded a version'
	rm -f /tmp/broken
	upgrade_os 5 0 --repair
	at foo 2
	at bar 2
	recorded 5

	d=$(os_dir 7)
	osdeb "$d" foo 3 'Depends: libfoo (= 3)' postinst 'exit 1'
	osdeb "$d" libfoo 3
	os_set 7
	upgrade_os 7 14
	at libfoo 3
	d=$(os_dir 8)
	osdeb "$d" foo 4 'Depends: libfoo (= 4)'
	osdeb "$d" libfoo 4
	os_set 8
	upgrade_os 8 10
	repair_named 8
	upgrade_os 8 0 --repair
	at foo 4
	at libfoo 4
	recorded 8

	gone_terminal 9 5 full
	gone_terminal 10 6 pipe
	echo "PASS $SCEN"
}

# gone_terminal SET VERSION full|pipe: a postinst fails in a run whose terminal is gone, as a hung-up
# one (every write fails) or as the closed pipe of a dropped SSH session (a write raises SIGPIPE).
# The reason is kept and the exit code is that of a failed script; the run after it names the repair.
gone_terminal() {
	d=$(os_dir "$1")
	if [ "$3" = pipe ]; then
		# The reader goes while apt runs: apt's own output is in files, and everything after it is not.
		osdeb "$d" bar "$2" '' postinst 'if [ -e /tmp/broken ]; then kill "$(cat /tmp/reader)"; sleep 1; echo "bar: no database"; exit 1; fi'
		os_set "$1"
		rm -f /tmp/tty
		mkfifo /tmp/tty
		cat /tmp/tty >/dev/null &
		echo $! >/tmp/reader
		: >/tmp/broken
		rc=0
		"$W/bin/ctrlz-node" upgrade os "$1" >/tmp/tty 2>&1 || rc=$?
	else
		osdeb "$d" bar "$2" '' postinst '[ ! -e /tmp/broken ] || { echo "bar: no database"; exit 1; }'
		os_set "$1"
		: >/tmp/broken
		rc=0
		"$W/bin/ctrlz-node" upgrade os "$1" >/dev/full 2>&1 || rc=$?
	fi
	eq "$rc" 14 "the exit code with a terminal that is gone ($3)"
	grep -qF 'bar: no database' /var/log/ctrlz-apt-os.log || fail "$3: the reason was not kept"
	upgrade_os "$1" 10
	if [ "$3" = full ]; then
		# The repair run with its terminal gone keeps the reason and the code too.
		rm -f /var/log/ctrlz-apt-os.log
		rc=0
		"$W/bin/ctrlz-node" upgrade os "$1" --repair >/dev/full 2>&1 || rc=$?
		eq "$rc" 14 'the exit code of a repair with a terminal that is gone'
		grep -qF 'bar: no database' /var/log/ctrlz-apt-os.log || fail 'the reason of the repair was not kept'
	fi
	rm -f /tmp/broken
	upgrade_os "$1" 0 --repair
	at bar "$2"
	recorded "$1"
}

# A prerm that fails: dpkg unwinds it, so the old version stays installed and there is nothing to
# configure; still no success, and the next run fails the same way until the cause is gone.
sc_os_prerm() {
	os_setup
	osdeb /tmp/host foo 1 '' prerm '[ ! -e /tmp/broken ] || [ "$1" != upgrade ] || exit 1'
	on_host /tmp/host/*.deb
	d=$(os_dir 5)
	osdeb "$d" foo 2 '' prerm '[ ! -e /tmp/broken ] || [ "$1" != failed-upgrade ] || exit 1'
	os_set 5
	: >/tmp/broken
	upgrade_os 5 14
	says 'the prerm script of foo failed'
	says 'dpkg holds no package half installed'
	at foo 1 'foo after a failed prerm'
	recorded '' 'a failed run recorded a version'
	upgrade_os 5 14
	recorded '' 'the second run without a repair recorded a version'
	rm -f /tmp/broken
	upgrade_os 5 0
	at foo 2
	recorded 5
	echo "PASS $SCEN"
}

# What the dry run refuses, each with its own code and nothing changed: a dependency that nothing
# holds, one the set holds and the host does not, a held package, and a host newer than the set; and
# what is refused before apt is asked, another architecture and another release.
sc_os_deps() {
	os_setup
	osdeb /tmp/host foo 1
	osdeb /tmp/host bar 1
	on_host /tmp/host/*.deb
	unchanged() {
		pkgs >/tmp/after
		cmp -s /tmp/before /tmp/after || fail "$1: a package changed"
		recorded "$2" "$1: a version was recorded"
	}

	d=$(os_dir 5)
	osdeb "$d" foo 2 'Depends: libmissing (>= 1)'
	osdeb "$d" bar 2
	os_set 5
	pkgs >/tmp/before
	upgrade_os 5 12
	says 'libmissing'
	says 'the set does not hold it'
	unchanged 'a missing dependency' ''

	# The set holds what is missing, two levels deep: a second new package and a newer version of a
	# library the host has. The command installs all of it.
	osdeb /tmp/host libbase 1
	on_host /tmp/host/libbase_1_all.deb
	d=$(os_dir 6)
	osdeb "$d" foo 2 'Depends: libnew'
	osdeb "$d" libnew 1 'Depends: libbase (>= 2), libnew2'
	osdeb "$d" libbase 2
	osdeb "$d" libnew2 1
	os_set 6
	pkgs >/tmp/before
	upgrade_os 6 12
	says 'sudo NEEDRESTART_MODE=l apt-get -y --no-remove'
	for f in libnew_1 libnew2_1 libbase_2; do says "/var/lib/ctrlz-upgrade/os/6/debs/$f""_all.deb"; done
	unchanged 'a new dependency' ''
	run_printed
	upgrade_os 6 0
	at foo 2
	recorded 6

	d=$(os_dir 7)
	osdeb "$d" foo 3
	osdeb "$d" bar 2
	os_set 7
	apt-mark hold bar >/dev/null || fail 'apt-mark hold'
	pkgs >/tmp/before
	upgrade_os 7 11
	says 'sudo apt-mark unhold bar'
	unchanged 'a held package' 6
	upgrade_os 7 11
	unchanged 'the second run with the hold' 6
	run_printed
	upgrade_os 7 0
	at foo 3
	at bar 2
	recorded 7

	osdeb /tmp/host libfoo 3
	on_host /tmp/host/libfoo_3_all.deb
	d=$(os_dir 8)
	osdeb "$d" foo 4 'Depends: libfoo (= 2)'
	osdeb "$d" libfoo 2
	os_set 8
	pkgs >/tmp/before
	upgrade_os 8 13
	says 'this host has libfoo 3, newer than the set allows'
	no_commands 'a host that needs no repair'
	unchanged 'a newer package on the host' 7

	# apt writes a strict bound as "<": the host is newer also when it is at the bound itself.
	d=$(os_dir 9)
	osdeb "$d" foo 5 'Depends: libfoo (<< 3)'
	os_set 9
	pkgs >/tmp/before
	upgrade_os 9 13
	says 'this host has libfoo 3, newer than the set allows'
	no_commands 'a strict bound'
	unchanged 'a strict bound' 7

	# What is missing needs something nobody has: no command that would only half install it.
	d=$(os_dir 10)
	osdeb "$d" foo 6 'Depends: libthing'
	osdeb "$d" libthing 1 'Depends: libgone'
	os_set 10
	pkgs >/tmp/before
	upgrade_os 10 12
	says 'the set does not hold all'
	no_commands 'a dependency the set cannot close'
	unchanged 'a dependency the set cannot close' 7

	d=$(os_dir 11)
	osdeb "$d" foo 7
	sed -i 's/^Architecture: all$/Architecture: arm64/' /tmp/debbuild/foo/DEBIAN/control
	dpkg-deb --root-owner-group --build /tmp/debbuild/foo "$d/foo_7_all.deb" >/dev/null || fail 'dpkg-deb of an arm64 package'
	os_set 11
	pkgs >/tmp/before
	upgrade_os 11 1
	says 'built for arm64'
	unchanged 'a package of another architecture' 7

	d=$(os_dir 12)
	osdeb "$d" foo 8
	os_set 12
	sed -i 's/24\.04/26.04/g' /etc/os-release
	upgrade_os 12 1
	says 'this host is not Ubuntu 24.04'
	unchanged 'another release of Ubuntu' 7
	sed -i 's/26\.04/24.04/g' /etc/os-release

	# A group of alternatives of which the set holds the second: apt prints that one on a line of its
	# own, and the command must take it.
	d=$(os_dir 13)
	osdeb "$d" foo 8 'Depends: liba | libb'
	osdeb "$d" libb 1
	os_set 13
	pkgs >/tmp/before
	upgrade_os 13 12
	says '/var/lib/ctrlz-upgrade/os/13/debs/libb_1_all.deb'
	unchanged 'an alternative of the set' 7
	run_printed
	upgrade_os 13 0
	at foo 8
	recorded 13

	# What is missing is in the set, and apt cannot take it beside a package of the host. Whether it
	# says so as a Breaks line or as a removal, no command comes of it.
	d=$(os_dir 14)
	osdeb "$d" foo 9 'Depends: libcut'
	osdeb "$d" libcut 1 'Breaks: bar (<< 9)'
	os_set 14
	pkgs >/tmp/before
	upgrade_os 14 12
	says 'bar'
	no_commands 'files that break a package of the host'
	unchanged 'files that break a package of the host' 13

	# What is missing is a virtual name that only a package of the set provides.
	d=$(os_dir 15)
	osdeb "$d" foo 10 'Depends: ctrlz-virtual'
	osdeb "$d" libprov 1 'Provides: ctrlz-virtual'
	os_set 15
	pkgs >/tmp/before
	upgrade_os 15 12
	says '/var/lib/ctrlz-upgrade/os/15/debs/libprov_1_all.deb'
	unchanged 'a virtual name of the set' 13
	run_printed
	upgrade_os 15 0
	at foo 10
	at libprov 1
	recorded 15
	echo "PASS $SCEN"
}

# cut_power kills the whole upgrade at once, as a power cut does: every process is stopped first, so
# that none of them sees another die and writes down a failure.
cut_power() {
	pids=
	for p in /proc/[0-9]*; do
		c=$(tr '\0' ' ' <"$p/cmdline" 2>/dev/null) || continue
		case $c in *ctrlz-node* | *apply-debs.sh* | *apt-get* | *dpkg* | *'sleep 600'*) pids="$pids ${p#/proc/}" ;; esac
	done
	# shellcheck disable=SC2086
	kill -STOP $pids 2>/dev/null
	# shellcheck disable=SC2086
	kill -KILL $pids 2>/dev/null
}

# HANG is a maintainer script that stops where cut_run cuts it.
HANG='if [ -e /tmp/hang ]; then : >/tmp/in-script; sleep 600; fi'

# cut_run CMD...: the command, cut while a maintainer script of it hangs.
cut_run() {
	: >/tmp/hang
	rm -f /tmp/in-script
	"$@" >/tmp/out 2>&1 &
	cut_pid=$!
	cut_wait=0
	while [ ! -e /tmp/in-script ]; do
		cut_wait=$((cut_wait + 1))
		[ "$cut_wait" -lt 600 ] || fail "no maintainer script ran: $*"
		sleep 0.1
	done
	cut_power
	wait "$cut_pid" 2>/dev/null
	rm -f /tmp/hang
}

# A run cut in the middle and repeated: once while a package is configured, once while its files are
# about to be written, and states made by hand as such a cut leaves them. The next run finds it and
# changes nothing; --repair brings dpkg back and finishes the set.
sc_os_cut() {
	os_setup
	osdeb /tmp/host foo 1
	osdeb /tmp/host bar 1
	on_host /tmp/host/*.deb
	v=1
	for script in postinst preinst; do
		v=$((v + 1))
		n=$((v + 3))
		d=$(os_dir "$n")
		osdeb "$d" foo "$v" '' "$script" "$HANG"
		osdeb "$d" bar "$v"
		os_set "$n"
		cut_run "$W/bin/ctrlz-node" upgrade os "$n"
		prev=$(cat /etc/ctrlz/versions/os_debs 2>/dev/null)
		pkgs >/tmp/before
		upgrade_os "$n" 10
		says 'dpkg was interrupted before this run'
		repair_named "$n"
		pkgs >/tmp/after
		cmp -s /tmp/before /tmp/after || fail "cut in $script: the run without --repair changed a package"
		recorded "$prev" "cut in $script: a version was recorded"
		upgrade_os "$n" 0 --repair
		at foo "$v" "foo after the cut in $script"
		at bar "$v" "bar after the cut in $script"
		recorded "$n"
	done

	# The cut between two unpacks: foo's new files are there and those of its sibling, which it needs
	# at exactly its version, are not.
	osdeb /tmp/host libfoo 1
	osdeb /tmp/host libpre 1
	on_host /tmp/host/libfoo_1_all.deb /tmp/host/libpre_1_all.deb
	d=$(os_dir 8)
	osdeb "$d" foo 4 'Depends: libfoo (= 4)'
	osdeb "$d" libfoo 4
	os_set 8
	dpkg --unpack "$d/foo_4_all.deb" >/tmp/dpkg.out 2>&1 || fail 'unpack of foo'
	upgrade_os 8 10
	upgrade_os 8 0 --repair
	at foo 4
	at libfoo 4
	recorded 8

	# A pre-dependency at the new version has to be configured before the other can be unpacked: bar,
	# unpacked at its new version, needs the new foo, which pre-depends on the new libpre.
	d=$(os_dir 9)
	osdeb "$d" bar 4 'Depends: foo (>= 5)'
	osdeb "$d" foo 5 'Pre-Depends: libpre (= 2)'
	osdeb "$d" libpre 2
	os_set 9
	dpkg --unpack "$d/bar_4_all.deb" >/tmp/dpkg.out 2>&1 || fail 'unpack of bar'
	upgrade_os 9 10
	upgrade_os 9 0 --repair
	at bar 4
	at foo 5
	at libpre 2
	recorded 9

	# A package that is unpacked, and whose newer version in the set needs what nobody has, is
	# configured at the version it has and stays there.
	d=$(os_dir 10)
	osdeb "$d" bar 5 'Depends: libgone'
	os_set 10
	dpkg --unpack "$(os_dir 9)/bar_4_all.deb" >/tmp/dpkg.out 2>&1 || fail 'unpack of bar'
	upgrade_os 10 10
	refused 10 12 'a newer version that needs what nobody has' --repair
	says 'libgone'
	says 'no package of the set was installed'
	at bar 4
	consistent 'after the refused repair'
	echo "PASS $SCEN"
}

# consistent: apt finds no broken dependency on the host.
consistent() {
	apt-get check >/tmp/dpkg.out 2>&1 || fail "$1: the host has broken dependencies"
}

# The other side of a repair: the packages of the host that stay. apt judges every file against them,
# so a repair breaks none of them and takes nothing back.
sc_os_cut_host() {
	os_setup
	osdeb /tmp/host bar 1
	osdeb /tmp/host libfoo 1
	osdeb /tmp/host libfoo-dev 1 'Depends: libfoo (= 1)'
	on_host /tmp/host/*.deb

	# An unrelated package is left unpacked while the set holds a newer library that a package of the
	# host, not of the set, pins. The repair configures the one and the set is refused.
	d=$(os_dir 5)
	osdeb "$d" bar 2
	osdeb "$d" libfoo 2
	os_set 5
	dpkg --unpack "$d/bar_2_all.deb" >/tmp/dpkg.out 2>&1 || fail 'unpack of bar'
	upgrade_os 5 10
	refused 5 '1|12' 'a set that does not fit the host' --repair
	at bar 2
	at libfoo 1
	at libfoo-dev 1
	consistent 'after the repair beside a pinned library'
	refused 5 '1|12' 'the same set once more'
	at libfoo 1

	# The broken package itself needs the newer library.
	osdeb /tmp/host foo 1
	on_host /tmp/host/foo_1_all.deb
	d=$(os_dir 6)
	osdeb "$d" foo 2 'Depends: libfoo (= 2)'
	osdeb "$d" libfoo 2
	os_set 6
	dpkg --unpack "$d/foo_2_all.deb" >/tmp/dpkg.out 2>&1 || fail 'unpack of foo'
	upgrade_os 6 10
	refused 6 10 'a broken package that needs what the host pins' --repair
	says 'libfoo-dev'
	says 'use a set that also holds what is named'
	at libfoo 1
	at libfoo-dev 1
	on_host /tmp/host/foo_1_all.deb
	dpkg -r libfoo-dev >/tmp/dpkg.out 2>&1 || fail 'removal of libfoo-dev'

	# The same with a new file that declares Breaks on a package of the host.
	osdeb /tmp/host baz 1
	on_host /tmp/host/baz_1_all.deb
	d=$(os_dir 7)
	osdeb "$d" foo 3 'Depends: libfoo (= 3)'
	osdeb "$d" libfoo 3 'Breaks: baz (<< 2)'
	os_set 7
	dpkg --unpack "$d/foo_3_all.deb" >/tmp/dpkg.out 2>&1 || fail 'unpack of foo'
	refused 7 10 'a new file that breaks a package of the host' --repair
	says 'baz'
	at libfoo 1
	at baz 1
	on_host /tmp/host/foo_1_all.deb
	dpkg -r baz >/tmp/dpkg.out 2>&1 || fail 'removal of baz'

	# The library is unpacked and a package of the host pins the old one: the set holds its new
	# version, and the run takes it along.
	osdeb /tmp/host foo 1 'Depends: libfoo (= 1)'
	on_host /tmp/host/foo_1_all.deb
	d=$(os_dir 8)
	osdeb "$d" foo 4 'Depends: libfoo (= 4)'
	osdeb "$d" libfoo 4
	os_set 8
	dpkg --unpack "$d/libfoo_4_all.deb" >/tmp/dpkg.out 2>&1 || fail 'unpack of libfoo'
	upgrade_os 8 10
	upgrade_os 8 0 --repair
	consistent 'after the repair that takes the pinning package along'
	at foo 4
	at libfoo 4
	recorded 8

	# The host's own upgrade went past the set and was cut: nothing takes the library back.
	osdeb /tmp/host libfoo 6
	d=$(os_dir 9)
	osdeb "$d" foo 5 'Depends: libfoo (= 5)'
	osdeb "$d" libfoo 5
	os_set 9
	dpkg --unpack /tmp/host/libfoo_6_all.deb >/tmp/dpkg.out 2>&1 || fail 'unpack of libfoo'
	upgrade_os 9 10
	refused 9 1 'a set older than the host' --repair
	says 'newer than the set'
	says 'broken dependencies before this run'
	at libfoo 6
	at foo 4

	# Nothing is left to install, and a package of the host still has a dependency nothing meets.
	d=$(os_dir 10)
	osdeb "$d" libfoo 5
	os_set 10
	refused 10 1 'a host with a broken dependency and nothing to install'
	says 'apt finds broken dependencies'
	# Once the host is whole again the same set, with still nothing to install, is recorded.
	dpkg -r foo >/tmp/dpkg.out 2>&1 || fail 'removal of foo'
	upgrade_os 10 0
	recorded 10

	# A pre-dependency whose script failed: it is unpacked, so it is configured before the package
	# that pre-depends on it is unpacked.
	osdeb /tmp/host py 1
	osdeb /tmp/host px 1 'Depends: py (= 1)'
	on_host /tmp/host/py_1_all.deb /tmp/host/px_1_all.deb
	d=$(os_dir 11)
	osdeb "$d" px 2 'Pre-Depends: py (= 2)'
	osdeb "$d" py 2 '' postinst '[ ! -e /tmp/broken ] || exit 1'
	os_set 11
	: >/tmp/broken
	dpkg --unpack "$d/py_2_all.deb" >/tmp/dpkg.out 2>&1 || fail 'unpack of py'
	dpkg --configure py >/tmp/dpkg.out 2>&1 && fail 'the postinst of py did not fail'
	upgrade_os 11 10
	refused 11 14 'a pre-dependency whose script still fails' --repair
	says 'no newer version of py'
	at px 1
	rm -f /tmp/broken
	upgrade_os 11 0 --repair
	consistent 'after the repair with a pre-dependency'
	at px 2
	at py 2
	recorded 11
	echo "PASS $SCEN"
}

# The states of --repair that the scenarios above do not make: packages that must be installed again
# (one at exactly the version of the set, one the set does not hold), a held one, an unfinished one of
# the host whose script fails, pending triggers, and a removal that was cut.
sc_os_repair() {
	os_setup
	osdeb /tmp/host foo 2 '' preinst "$HANG"
	osdeb /tmp/host bar 1
	on_host /tmp/host/foo_2_all.deb /tmp/host/bar_1_all.deb

	# Cut while the version that is there was installed again, and the set holds that version.
	d=$(os_dir 5)
	osdeb "$d" bar 2
	cp /tmp/host/foo_2_all.deb "$d/"
	os_set 5
	cut_run dpkg --unpack "$d/foo_2_all.deb"
	eq "$(state foo)" 'install half-installed reinstreq' 'foo after the cut'
	upgrade_os 5 10
	upgrade_os 5 0 --repair
	eq "$(state foo)" 'install installed ok' 'foo after the repair'
	at foo 2
	at bar 2
	recorded 5

	# The same of a package the set does not hold: the set cannot finish it.
	osdeb /tmp/host baz 1 '' preinst "$HANG"
	on_host /tmp/host/baz_1_all.deb
	cut_run dpkg --unpack /tmp/host/baz_1_all.deb
	d=$(os_dir 6)
	osdeb "$d" foo 3
	os_set 6
	upgrade_os 6 10
	refused 6 10 'a package to reinstall that the set does not hold' --repair
	says 'baz'
	says 'use a set that also holds what is named'
	at foo 2
	on_host /tmp/host/baz_1_all.deb
	upgrade_os 6 0 --repair
	at foo 3
	recorded 6

	# A held package is unfinished and the set has a newer version of it.
	broken='[ ! -e /tmp/broken ] || exit 1'
	osdeb /tmp/host kept 1
	on_host /tmp/host/kept_1_all.deb
	d=$(os_dir 7)
	osdeb "$d" kept 2 '' postinst "$broken"
	os_set 7
	: >/tmp/broken
	upgrade_os 7 14
	apt-mark hold kept >/dev/null || fail 'apt-mark hold'
	d=$(os_dir 8)
	osdeb "$d" kept 3
	os_set 8
	refused 8 11 'a held package that is unfinished' --repair
	says 'sudo apt-mark unhold kept'
	eq "$(state kept)" 'hold half-configured ok' 'the held package'
	run_printed
	upgrade_os 8 0 --repair
	at kept 3
	recorded 8

	# A package of the host that the set does not hold, whose script fails: nothing goes in on top.
	rm -f /tmp/broken
	osdeb /tmp/host qux 1 '' postinst "$broken"
	on_host /tmp/host/qux_1_all.deb
	: >/tmp/broken
	dpkg -i /tmp/host/qux_1_all.deb >/tmp/dpkg.out 2>&1 && fail 'the postinst of qux did not fail'
	d=$(os_dir 9)
	osdeb "$d" bar 3
	os_set 9
	upgrade_os 9 10
	refused 9 14 'an unfinished package of the host whose script fails' --repair
	says 'the postinst script of qux failed'
	at bar 2
	rm -f /tmp/broken
	upgrade_os 9 0 --repair
	at qux 1
	at bar 3
	recorded 9

	# Only triggers are pending.
	mkdeb trig 1
	printf 'interest-noawait /usr/share/ctrlz-trig\n' >/tmp/debbuild/trig/DEBIAN/triggers
	printf '#!/bin/sh\n[ "$1" != triggered ] || : >/tmp/triggered\n' >/tmp/debbuild/trig/DEBIAN/postinst
	chmod 0755 /tmp/debbuild/trig/DEBIAN/postinst
	dpkg-deb --root-owner-group --build /tmp/debbuild/trig /tmp/host/trig_1_all.deb >/dev/null || fail 'dpkg-deb trig'
	mkdeb act 1
	mkdir -p /tmp/debbuild/act/usr/share/ctrlz-trig
	echo act >/tmp/debbuild/act/usr/share/ctrlz-trig/act
	dpkg-deb --root-owner-group --build /tmp/debbuild/act /tmp/host/act_1_all.deb >/dev/null || fail 'dpkg-deb act'
	on_host /tmp/host/trig_1_all.deb
	dpkg --no-triggers -i /tmp/host/act_1_all.deb >/tmp/dpkg.out 2>&1 || fail 'install of act'
	eq "$(state trig)" 'install triggers-pending ok' 'trig before the run'
	d=$(os_dir 10)
	osdeb "$d" bar 4
	os_set 10
	upgrade_os 10 10
	says 'trig 1 is triggers-pending'
	rm -f /tmp/triggered
	upgrade_os 10 0 --repair
	[ -e /tmp/triggered ] || fail 'the trigger was not processed'
	at trig 1
	at bar 4
	recorded 10

	# A removal that was cut: it is finished, and no file of the set brings the package back.
	osdeb /tmp/host gone 1 '' prerm "$HANG"
	on_host /tmp/host/gone_1_all.deb
	cut_run dpkg -r gone
	eq "$(state gone)" 'deinstall half-configured ok' 'the package whose removal was cut'
	d=$(os_dir 11)
	osdeb "$d" gone 2
	osdeb "$d" bar 5
	os_set 11
	upgrade_os 11 10
	says 'sudo dpkg --remove gone'
	refused 11 10 'a removal that was cut' --repair
	says 'sudo dpkg --remove gone'
	at bar 4
	run_printed
	upgrade_os 11 0
	at bar 5
	[ "$(dpkg-query -W -f='${db:Status-Status}' gone 2>/dev/null)" != installed ] || fail 'the removed package is back'
	recorded 11
	echo "PASS $SCEN"
}

case $SCEN in
happy) sc_happy ;;
apt-purge) sc_apt_purge ;;
apt-partial) sc_apt_partial ;;
apt-broken) sc_apt_broken ;;
apply-debs) sc_apply_debs ;;
os-release) sc_os_release ;;
wrong-root) sc_wrong_root ;;
wrong-verify) sc_wrong_verify ;;
wrong-script) sc_wrong_script ;;
outside-grant) sc_outside_grant ;;
one-signature) sc_one_signature ;;
file-tampered) sc_file_tampered ;;
file-not-listed) sc_file_not_listed ;;
lab-root-in-production) sc_lab_root_in_production ;;
old-unbound) sc_old_unbound ;;
group-drift) sc_group_drift ;;
token-arguments) sc_token_arguments ;;
bad-addresses) sc_bad_addresses ;;
upgrade) sc_upgrade ;;
upgrade-tampered) sc_upgrade_tampered ;;
timesyncd) sc_timesyncd ;;
unbound-restart) sc_unbound_restart ;;
planted-links) sc_planted_links ;;
agent-running) sc_agent_running ;;
account-drift) sc_account_drift ;;
oversized) sc_oversized ;;
host-quirks) sc_host_quirks ;;
upgrade-failure) sc_upgrade_failure ;;
newer-package) sc_newer_package ;;
locked-library) sc_locked_library ;;
resolver) sc_resolver ;;
host-downloads) sc_host_downloads ;;
unit-upgrade) sc_unit_upgrade ;;
unit-policy) sc_unit_policy ;;
unit-refusals) sc_unit_refusals ;;
unit-rollback) sc_unit_rollback ;;
unit-verdicts) sc_unit_verdicts ;;
unit-manual-rollback) sc_unit_manual_rollback ;;
unit-resume) sc_unit_resume ;;
os-good) sc_os_good ;;
os-postinst) sc_os_postinst ;;
os-prerm) sc_os_prerm ;;
os-deps) sc_os_deps ;;
os-cut) sc_os_cut ;;
os-cut-host) sc_os_cut_host ;;
os-repair) sc_os_repair ;;
*)
	echo "unknown scenario" >&2
	exit 2
	;;
esac
