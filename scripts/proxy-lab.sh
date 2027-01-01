#!/bin/sh
# The lab of p4b-proxy 15.2, 15.4 (G7), 15.6 and 15.7 (internal/proxylab, build tag ctrlz_xraylab): the host is made a node, with the
# release build of ctrlz-node in the packaged units, unchanged, under the host's own systemd, and the pinned
# Xray. Accounts, directories, files and sysctl keys are read from the packaging lists. Only the world around
# the node is the lab's, in three network namespaces: clients, a router in front of the host, and the far side
# with the hub, the exits, the sites and the resolver. All their addresses are public-class ones, because the
# node refuses any other, and no route leads out of the host.
#
# Usage: sh scripts/proxy-lab.sh <uids|load|attacks|faults>
#
# Needs: a running systemd, root or passwordless sudo, and CTRLZ_XRAY_BIN naming the pinned binary. It installs
# unbound, nftables, conntrack and polkitd when the host lacks them, and it makes a node of the host: it is for
# a throwaway host, refuses one that has a unit, an account or a path of a node, and removes what it made on
# exit. CTRLZ_LAB_TARGET=1, on a server of the target size with at least 8 processors, also judges 2 Gbit/s
# spliced, DNS p99 within 10% and the DNS line while the Grant table fills at full speed (T-374).
#
# Every case prints one line that starts with PROXYLOAD. The verdict is read from the test's own output: a case
# passes only with "--- PASS" and a line with verdict=pass, so one that skipped, never ran or stopped half way
# cannot read as green, and a test that ran without being on the list below fails the run.
#
# Each test runs in a process of its own with a time limit of its own, on a node and a world made anew, so that
# a case that hangs takes its own verdict and no other one (run 4 of the lab lost three cases to one).
set -eu
umask 022
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"

fail() {
  echo "proxy-lab: $*" >&2
  exit 1
}

# The cases of each part, as Test:case. internal/proxylab/list_test.go holds this list to the tests there are.
part=${1:-}
case $part in
load)
  cases="TestLoadOne:one TestLoadSpread:spread TestLoadGrants:grants TestLoadGrantsUnpaced:unpaced
    TestLoadConfigs:configs TestLoadSplice:splice TestLoadPending:pending TestLoadXHTTP:xhttp"
  ;;
attacks)
  cases="TestAttackSilent16:silent16 TestAttackSilent64:silent64 TestAttackOneByte:onebyte TestAttackSynFlood:synflood
    TestAttackOneTenant:onetenant TestAttackShared:shared TestAttackReader1:reader1 TestAttackReaders:readers
    TestAttackSlowDoH:slowdoh TestAttackLogo:logo TestAttackHeaders:headers"
  ;;
# router is judged inside the test stateful, in the drain that test waits out anyway. The tests run in the order
# of the list, and stateful, the longest, comes last.
faults)
  cases="TestFaultFlush:flush TestFaultFlushFail:flushfail TestFaultDNSRestart:dnsrestart TestFaultLiveEdit:liveedit
    TestFaultSilent:silent TestFaultStall:stall TestFaultWireguard:wireguard TestFaultBind:bind
    TestFaultStateful:stateful TestFaultStateful:router"
  ;;
uids)
  cases="TestUidsDials:dials TestUidsDialsECN:ecn TestUidsDirect:finalrules TestUidsInbounds:inbounds
    TestUidsSockets:sockets TestUidsSample:g7procs TestUidsFiles:g7files"
  ;;
*)
  fail "usage: sh scripts/proxy-lab.sh <uids|load|attacks|faults>"
  ;;
esac

as_root() {
  if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n "$@"; fi
}

# How long the process of one test may run, in minutes: about twice what it took in the runs so far,
# and for the faults that wait on the node, what p4b-proxy 15.6 lets them take.
limit_of() {
  case $1 in
  TestFaultStateful) echo 20 ;;
  TestLoadConfigs) echo 11 ;;
  # TestFaultBind waits out the judge time and the grace of two moves of an address, about 3 min of it.
  TestFaultStall | TestFaultWireguard | TestFaultBind) echo 10 ;;
  TestFaultSilent) echo 9 ;;
  TestLoadOne | TestAttackReader1 | TestAttackReaders | TestAttackLogo) echo 8 ;;
  # The fill of TestLoadGrants goes at a stated rate, about two minutes of it (15.7).
  TestLoadGrants) echo 8 ;;
  TestAttackOneTenant | TestFaultLiveEdit) echo 7 ;;
  TestLoadPending | TestFaultDNSRestart) echo 6 ;;
  *) echo 5 ;;
  esac
}

bin=${CTRLZ_XRAY_BIN:-}
[ -n "$bin" ] && [ -x "$bin" ] || fail "CTRLZ_XRAY_BIN does not name the Xray binary"
[ -d /run/systemd/system ] || fail "no running systemd"
release=$(sed -n 's/^const Release = "\(v[0-9.]*\)"$/\1/p' internal/xraylab/bin.go)
[ -n "$release" ] || fail "internal/xraylab/bin.go names no release"

groups=$(awk '$1 == "group" { print $2 }' packaging/accounts.conf)
users=$(awk '$1 == "user" { print $2 }' packaging/accounts.conf)
# The host's time service stays as it is, so chrony's two files are not installed.
dests=$(awk '!/^#/ && NF == 3 && $1 !~ /chrony/ { print $2 }' packaging/files.conf)
units="ctrlz-agent.service ctrlz-proxy.service ctrlz-block.service ctrlz-xrayctl.service ctrlz-dns.service
  ctrlz-xray@a.service ctrlz-xray@b.service ctrlz-unbound.service"
spaces="ctrlz-c ctrlz-r ctrlz-f"
labca=/usr/local/share/ca-certificates/ctrlz-proxylab.crt
# What a node keeps and what a case leaves in it; the rest of paths is what the lab installed.
state_paths="/etc/ctrlz /var/lib/ctrlz /var/lib/ctrlz-upgrade /var/lib/ctrlz-unbound /var/lib/ctrlz-unbound-free
  /run/ctrlz /run/ctrlz-link /run/ctrlz-block /run/ctrlz-xrayctl /run/ctrlz-xray-a /run/ctrlz-xray-b $labca"
paths="$state_paths /usr/local/lib/ctrlz /usr/local/bin/ctrlz-node"
# Ubuntu's unbound package makes its AppArmor local file itself, so that one says nothing about a node.
apparmor=/etc/apparmor.d/local/usr.sbin.unbound

for u in $units ctrlz-unbound-free.service; do
  systemctl cat "$u" >/dev/null 2>&1 && fail "this host has the unit $u; the lab does not touch a real node"
done
for u in $users; do
  id "$u" >/dev/null 2>&1 && fail "this host has the account $u; the lab does not touch a real node"
done
for g in $groups; do
  getent group "$g" >/dev/null 2>&1 && fail "this host has the group $g; the lab does not touch a real node"
done
for p in $paths $dests; do
  [ "$p" = "$apparmor" ] && continue
  [ -e "$p" ] && fail "$p exists; the lab does not touch a real node"
done
for n in $spaces; do
  [ -e "/run/netns/$n" ] && fail "the namespace $n exists"
done

PATH="$PATH:/usr/sbin:/sbin"
missing=
command -v unbound >/dev/null 2>&1 || missing="$missing unbound"
# The trust anchor and the root hints that the agent's configs name. Ubuntu's unbound does not
# require the package, and a node's installer does (packaging/install/apply.sh).
[ -f /usr/share/dns/root.key ] && [ -f /usr/share/dns/root.hints ] || missing="$missing dns-root-data"
command -v nft >/dev/null 2>&1 || missing="$missing nftables"
command -v conntrack >/dev/null 2>&1 || missing="$missing conntrack"
command -v pkaction >/dev/null 2>&1 || missing="$missing polkitd"
# The part uids enters a unit's mount namespace and reads the listeners; these come with every Ubuntu.
for p in ss nsenter setpriv chrt pkill systemd-run; do
  command -v "$p" >/dev/null 2>&1 || fail "no $p program"
done
# It also routes a few private addresses into the lab through a table of its own, which it removes
# on exit, so the table and its preference have to be free.
if ip rule show | grep -q '^90:'; then fail "this host has a routing rule with preference 90"; fi
[ -z "$(ip route show table 90 2>/dev/null)" ] || fail "this host has routes in table 90"
if [ -n "$missing" ]; then
  as_root apt-get update -qq
  # shellcheck disable=SC2086 # a list of package names
  as_root apt-get install -y -qq --no-install-recommends $missing
fi

# The case flushfail moves this program aside for half a minute; a run cut short must not leave it there.
nftbin=$(command -v nft) || fail "no nft program"

work=$(mktemp -d)
# The lab runs itself again as ctrlz-proxy, which has to reach the binary.
chmod 0755 "$work"

# Built as the caller, so that the Go caches stay its own. The node is the release build.
CGO_ENABLED=0 go build -trimpath -o "$work/ctrlz-node" ./cmd/ctrlz-node
CGO_ENABLED=0 go test -c -tags ctrlz_xraylab -o "$work/proxylab.test" ./internal/proxylab

# What the host had, to put back.
# (tcp_ecn is no key of the packaging: the part uids turns it on for one case.)
for k in net.ipv4.tcp_ecn $(sed -n 's/^-\{0,1\}\([a-z0-9_.]*\) *=.*/\1/p' packaging/sysctl/60-ctrlz.conf); do
  v=$(sysctl -n "$k" 2>/dev/null) && printf '%s=%s\n' "$k" "$v" >>"$work/sysctl.before"
done
[ -f "$apparmor" ] && cp "$apparmor" "$work/apparmor.before"
had_apport=
systemctl is-enabled --quiet apport.service 2>/dev/null && had_apport=1

# Every process the lab started beside its test: those in the namespaces, and the tenant's and the
# others of the test binary on the host. The bracket keeps pkill from the sudo that carries the pattern.
kill_lab() {
  as_root systemctl stop proxylab-echo.service >/dev/null 2>&1 || true
  as_root pkill -9 -f "$work/proxylab[.]test" >/dev/null 2>&1 || true
  for n in $spaces; do
    for p in $(as_root ip netns pids "$n" 2>/dev/null); do as_root kill -9 "$p" 2>/dev/null || true; done
  done
}

# The world goes with its namespaces, and with them every table of nftables, address and route that a
# case put in one. The host keeps only what hangs on no link: the rule and the table of the part uids.
drop_world() {
  while as_root ip rule del pref 90 >/dev/null 2>&1; do :; done
  as_root ip route flush table 90 >/dev/null 2>&1 || true
  # The link first: it goes at once, and a namespace takes its own links away only some time later.
  as_root ip link del ctrlz-h >/dev/null 2>&1 || true
  for n in $spaces; do as_root ip netns del "$n" >/dev/null 2>&1 || true; done
}

cleanup() {
  set +e
  kill_lab
  # shellcheck disable=SC2086 # a list of unit names
  as_root systemctl stop $units ctrlz-unbound-free.service >/dev/null 2>&1
  [ -e "$nftbin.ctrlz-lab" ] && as_root mv -f "$nftbin.ctrlz-lab" "$nftbin"
  as_root nft delete table inet ctrlz_agent >/dev/null 2>&1
  for d in $dests; do as_root rm -f "$d"; done
  [ -f "$work/apparmor.before" ] && as_root install -D -m 0644 "$work/apparmor.before" "$apparmor"
  as_root rm -rf /etc/systemd/system/ctrlz-dns.service.d
  as_root systemctl daemon-reload
  as_root systemctl reset-failed >/dev/null 2>&1
  # shellcheck disable=SC2086 # a list of paths
  as_root rm -rf $paths
  as_root update-ca-certificates >/dev/null 2>&1
  for u in $users; do as_root userdel "$u" >/dev/null 2>&1; done
  for g in $groups; do as_root groupdel "$g" >/dev/null 2>&1; done
  drop_world
  if [ -f "$work/sysctl.before" ]; then
    while IFS= read -r kv; do as_root sysctl -qw "$kv" >/dev/null 2>&1; done <"$work/sysctl.before"
  fi
  as_root systemctl unmask unbound.service unbound-resolvconf.service >/dev/null 2>&1
  if [ -n "$had_apport" ]; then
    as_root systemctl unmask apport.service >/dev/null 2>&1
    as_root systemctl enable --now apport.service >/dev/null 2>&1
  fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

# ---- the node, as packaging/install puts it there

for g in $groups; do as_root groupadd --system "$g"; done
awk '$1 == "user" { print $2, $3, $4 }' packaging/accounts.conf | while read -r name group home; do
  as_root useradd --system --gid "$group" --no-create-home --home-dir "$home" --shell /usr/sbin/nologin "$name"
done
awk '$1 == "member" { print $2, $3 }' packaging/accounts.conf | while read -r name group; do
  as_root usermod -aG "$group" "$name"
done
awk '!/^#/ && NF == 3 && $1 !~ /chrony/ { print $1, $2, $3 }' packaging/files.conf | while read -r src dest mode; do
  as_root install -D -m "$mode" "packaging/$src" "$dest"
done
as_root systemctl disable --now unbound.service >/dev/null 2>&1 || true
as_root systemctl mask unbound.service unbound-resolvconf.service >/dev/null 2>&1 || true
# The agent refuses to run Unbound while a core dump could be kept, and apport takes core_pattern.
if [ -n "$had_apport" ]; then
  as_root systemctl disable --now apport.service >/dev/null 2>&1 || true
  as_root systemctl mask apport.service >/dev/null 2>&1 || true
fi
as_root modprobe nf_conntrack >/dev/null 2>&1 || true
as_root sysctl -qp /etc/sysctl.d/60-ctrlz.conf
if command -v apparmor_parser >/dev/null 2>&1 && [ -f /etc/apparmor.d/usr.sbin.unbound ] &&
  [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ]; then
  as_root apparmor_parser -r /etc/apparmor.d/usr.sbin.unbound
fi
percent=$(sed -n 's/^DNS_GOMEMLIMIT_PERCENT=//p' packaging/install/apply.sh)
[ -n "$percent" ] || fail "packaging/install/apply.sh names no DNS_GOMEMLIMIT_PERCENT"
kb=$(awk '$1 == "MemTotal:" { print $2 }' /proc/meminfo)
as_root install -d -m 0755 /etc/systemd/system/ctrlz-dns.service.d
printf '[Service]\nEnvironment=GOMEMLIMIT=%sMiB\n' "$((kb * percent / 100 / 1024))" |
  as_root tee /etc/systemd/system/ctrlz-dns.service.d/10-limits.conf >/dev/null
as_root install -m 0755 "$work/ctrlz-node" /usr/local/bin/ctrlz-node
as_root install -D -m 0755 "$bin" "/usr/local/lib/ctrlz/xray/$release/xray"
as_root systemctl daemon-reload

# The directories of a node as its install leaves them, before the agent has run.
make_state() {
  grep '^/' packaging/dirs.conf | while read -r path owner group mode; do
    as_root install -d -m "$mode" -o "$owner" -g "$group" "$path"
  done
  printf '%s\n' "$release" | as_root tee /etc/ctrlz/versions/xray.allow >/dev/null
  as_root systemd-tmpfiles --create /etc/tmpfiles.d/ctrlz.conf
}

# ---- the world around it (the addresses are those of internal/proxylab/env_test.go and client_test.go)

{
  i=0
  while [ "$i" -lt 800 ]; do
    echo "addr add 11.91.$((1 + i / 250)).$((1 + i % 250))/32 dev lo"
    i=$((i + 1))
  done
  echo "addr add 11.91.250.1/32 dev lo"
  i=1
  while [ "$i" -le 200 ]; do
    echo "addr add 11.91.100.$i/32 dev lo"
    i=$((i + 1))
  done
} >"$work/sources.batch"

make_world() {
  for n in $spaces; do
    as_root ip netns add "$n"
    as_root ip -n "$n" link set lo up
  done
  as_root ip link add ctrlz-h type veth peer name to-host netns ctrlz-r
  as_root ip link add to-client netns ctrlz-r type veth peer name eth netns ctrlz-c
  as_root ip link add to-far netns ctrlz-r type veth peer name eth netns ctrlz-f
  # The host: its link to the router, DNS_IP and PROXY_IP.
  for a in 11.90.0.1/30 11.90.1.1/32 11.90.1.2/32; do as_root ip addr add "$a" dev ctrlz-h; done
  as_root ip link set ctrlz-h up
  as_root ip route add 11.91.0.0/16 via 11.90.0.2
  as_root ip route add 11.92.0.0/24 via 11.90.0.2
  # The router.
  as_root ip -n ctrlz-r addr add 11.90.0.2/30 dev to-host
  as_root ip -n ctrlz-r addr add 11.93.0.1/30 dev to-client
  as_root ip -n ctrlz-r addr add 11.92.0.1/24 dev to-far
  for i in to-host to-client to-far; do as_root ip -n ctrlz-r link set "$i" up; done
  as_root ip -n ctrlz-r route add 11.90.1.0/24 via 11.90.0.1
  as_root ip -n ctrlz-r route add 11.91.0.0/16 via 11.93.0.2
  as_root ip netns exec ctrlz-r sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 \
    net.ipv4.conf.to-host.rp_filter=0 net.ipv4.conf.to-client.rp_filter=0 net.ipv4.conf.to-far.rp_filter=0
  # The clients: one address for each source a case needs.
  as_root ip -n ctrlz-c addr add 11.93.0.2/30 dev eth
  as_root ip -n ctrlz-c link set eth up
  as_root ip -n ctrlz-c route add default via 11.93.0.1
  as_root ip -n ctrlz-c -batch "$work/sources.batch"
  # A small receive buffer, so that a slow reader's data stays in the node and not in the client.
  as_root ip netns exec ctrlz-c sysctl -qw "net.ipv4.tcp_rmem=4096 16384 65536" "net.ipv4.ip_local_port_range=1024 65535" \
    net.ipv4.tcp_tw_reuse=1
  # The far side.
  for a in 2 10 20 30 31 32 33 34 35 36 40 41 53 80; do as_root ip -n ctrlz-f addr add "11.92.0.$a/24" dev eth; done
  as_root ip -n ctrlz-f link set eth up
  as_root ip -n ctrlz-f route add default via 11.92.0.1
  as_root ip netns exec ctrlz-f sysctl -qw "net.ipv4.tcp_wmem=4096 16384 65536" net.core.somaxconn=8192
}

# Between two tests the node and the world are made as new: a case that hung, or ended without its
# cleanups, leaves processes, running units, tables of nftables, addresses, routes, a moved nft
# program and a node with state, and none of that may reach the next one.
reset_lab() {
  kill_lab
  # shellcheck disable=SC2086 # a list of unit names
  as_root systemctl stop $units ctrlz-unbound-free.service >/dev/null 2>&1 || true
  if [ -e "$nftbin.ctrlz-lab" ]; then as_root mv -f "$nftbin.ctrlz-lab" "$nftbin"; fi
  as_root nft delete table inet ctrlz_agent >/dev/null 2>&1 || true
  as_root rm -f /etc/systemd/system/ctrlz-dns.service.d/20-lab-gctrace.conf
  as_root systemctl daemon-reload
  as_root systemctl reset-failed >/dev/null 2>&1 || true
  # shellcheck disable=SC2086 # a list of paths
  as_root rm -rf $state_paths
  as_root update-ca-certificates >/dev/null 2>&1
  drop_world
  # A case of the part uids turns tcp_ecn on, and one that hung did not put it back.
  if ecn=$(grep '^net.ipv4.tcp_ecn=' "$work/sysctl.before"); then as_root sysctl -qw "$ecn"; fi
  as_root sysctl -qp /etc/sysctl.d/60-ctrlz.conf
  make_state
  make_world
}

# The output of one test, its middle left out when it is huge: a process ended from outside prints
# every goroutine it has, which in run 4 was 337 MB.
show() {
  if [ "$(wc -c <"$1")" -le 3000000 ]; then
    cat "$1"
    return
  fi
  head -c 1500000 "$1"
  echo
  echo "proxy-lab: the middle of this output of $(wc -c <"$1") bytes is left out"
  tail -c 500000 "$1"
}

# The node's alerts of a test that failed, which hold no name, address or key, said before the node
# is made anew. The collections of dns, which the case grants has it write, are left out here.
journals() {
  for u in ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-block ctrlz-xrayctl; do
    echo "== $u"
    as_root journalctl -u "$u.service" --since "$1" --no-pager -o cat | grep -v '^gc [0-9]' | tail -n 40 || true
  done
}

make_state
make_world

systemctl --version | head -n 1

tests=
order=
for c in $cases; do
  t=${c%%:*}
  # One test may carry two cases, and runs once.
  case " $order " in
  *" $t "*) ;;
  *) order="$order $t" tests="$tests|$t" ;;
  esac
done
tests=${tests#|}
# The part ends within this time whatever its tests do, inside the limit of the CI job. faults waits
# out a drain of 10 min and two fills of sockets, one case after another.
minutes=45
[ "$part" = faults ] && minutes=65
[ "$part" = uids ] && minutes=15
status=0
bad=
began=$(date '+%Y-%m-%d %H:%M:%S')
deadline=$(($(date +%s) + minutes * 60))
: >"$work/out"
first=1
for t in $order; do
  left=$((deadline - $(date +%s)))
  if [ "$left" -lt 120 ]; then
    echo "proxy-lab: no time left in the part for $t" >&2
    bad=1
    continue
  fi
  limit=$(($(limit_of "$t") * 60))
  [ "$limit" -le "$left" ] || limit=$left
  if [ -z "$first" ]; then
    # In a shell of its own, so that set -e holds inside and the figures of the part are still said.
    set +e
    (
      set -e
      reset_lab
    )
    rc=$?
    set -e
    if [ "$rc" != 0 ]; then
      echo "proxy-lab: the lab could not be made anew before $t" >&2
      bad=1
      break
    fi
  fi
  first=
  case_began=$(date '+%Y-%m-%d %H:%M:%S')
  code=0
  # The load runs at nice 10, and the normal tenant's process puts itself above it. The test ends a
  # case of its own 30 s before the limit, with its line and short stacks; the two limits behind that
  # are for a process that no longer can.
  (cd internal/proxylab && as_root env CTRLZ_PROXY_LAB=1 CTRLZ_LAB_TARGET="${CTRLZ_LAB_TARGET:-}" \
    CTRLZ_LAB_BASELINE="$work/baseline" CTRLZ_LAB_CASE_LIMIT="$((limit - 30))s" \
    timeout -s QUIT -k 30s "$((limit + 60))s" nice -n 10 "$work/proxylab.test" -test.run "^$t\$" -test.v \
    -test.count=1 -test.timeout "${limit}s") \
    >"$work/case" 2>&1 || code=$?
  show "$work/case"
  cat "$work/case" >>"$work/out"
  if [ "$code" != 0 ]; then
    status=$code
    journals "$case_began"
  fi
done

if grep -q -e '--- SKIP' -e 'no tests to run' "$work/out"; then
  echo "proxy-lab: a case skipped or did not run, which is a failure" >&2
  bad=1
fi
for c in $cases; do
  t=${c%%:*}
  name=${c#*:}
  grep -q -e "^--- PASS: $t " "$work/out" || { echo "proxy-lab: no pass reported for $t" >&2 && bad=1; }
  grep -q -e "^PROXYLOAD part=$part case=$name verdict=pass " "$work/out" ||
    { echo "proxy-lab: the case $name has no line with verdict=pass" >&2 && bad=1; }
done
for t in $(sed -n 's/^=== RUN  *\(Test[A-Za-z0-9_]*\).*/\1/p' "$work/out" | sort -u); do
  case "|$tests|" in
  *"|$t|"*) ;;
  *) echo "proxy-lab: $t ran and is not on the list" >&2 && bad=1 ;;
  esac
done
echo "proxy-lab: the figures"
grep '^PROXYLOAD ' "$work/out" || true
# What every unit of the node complained of since the part began, and not only its last lines: a
# part that passes can hide an alert or a restart as well. NRestarts is that of the last start of a
# unit, since every case starts the node anew; the lines of systemd cover the whole part.
# shellcheck disable=SC2086 # a list of unit names
for u in $units ctrlz-unbound-free.service; do
  echo "== complaints of $u (NRestarts $(systemctl show -p NRestarts --value "$u" 2>/dev/null))"
  as_root journalctl -u "$u" --since "$began" --no-pager -o short-precise |
    grep -e ' alert ' -e 'Scheduled restart job' -e '[Oo][Oo][Mm]' -e 'Failed with result' | tail -n 60 || true
done
# A kill for memory, orphans, a full neighbour or connection-tracking table and SYN floods are said by
# the kernel alone.
echo "== complaints of the kernel"
as_root journalctl -k --since "$began" --no-pager -o short-precise |
  grep -i -e 'oom' -e 'orphan' -e 'neighbour' -e 'conntrack' -e 'SYN flooding' -e 'out of memory' -e 'TCP: ' | tail -n 60 || true
if [ "$status" != 0 ] || [ -n "$bad" ]; then
  fail "the part $part failed"
fi
echo "proxy-lab: $part ok"
