#!/bin/sh
# The tests of internal/agent/unbound that need a real Unbound (build tag unboundlab), on the two
# rendered configurations of the node. T-031's injection test: with a hostile root in the lab, no
# private or injected address may reach a client. The health probe of the Unbound upgrade: with no
# root it may ask, both answer localhost from the built-in zone; with a signed local root zone, in
# the isolated shape and in the fresh one with its ZONEMD proof, they also answer the root and a
# new name, and with a wrong trust anchor or a wrong digest they still answer localhost and
# nothing else. Used by the job "unbound" of the GitHub workflow and by
# scripts/conformance.sh.
#
# Needs: an installed unbound, and root or passwordless sudo for two host changes the test cannot
# make itself. Unbound will not query a non-public address (that is the point of its
# do-not-query-address list), so the lab root cannot be on loopback: it takes a public-class
# address added to lo, and it answers on port 53, which an unprivileged user may not bind until
# net.ipv4.ip_unprivileged_port_start is lowered. Both are undone on exit when this script made them.
#
# TestUnitsOnRealSystemdLab (internal/pkgcheck) judges the node's own units on the
# same systemd: a unit that crashes leaves no goroutine in the journal, and the memory ceiling
# of ctrlz-dns is the cgroup limit the kernel holds. It installs throwaway units under /run.
#
# TestHostFilterRealNftLab (internal/agent/hostcheck) holds the host filter check against a real
# nft on a ruleset over 1 MiB, and on rulesets written by nft and iptables-nft-restore as a
# host, Docker, ufw and fail2ban write theirs, inside a network namespace it makes and removes,
# so no rule of this host is read or changed. It needs the nftables, iptables and iproute2
# packages.
#
# The restart test (TestRestartSeenLab) needs a running systemd and the same root or sudo: it
# installs a throwaway ctrlz-unbound.service under /run, restarts it from outside the supervisor
# and expects the supervisor to see the new main process. It refuses a host that has that unit.
#
# TestResendLab asks a real Unbound the query the node's udp client sends a second time: once
# with the first datagram lost, once with both reaching it together.
#
# A skip is a failure: the verdict is read from the test's own output, so a test that skipped,
# or never ran, cannot read as green.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"
addr=11.0.0.53

as_root() {
  if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n "$@"; fi
}

if ! command -v unbound >/dev/null 2>&1 && [ ! -x /usr/sbin/unbound ]; then
  echo "unbound-lab: no unbound binary (apt-get install unbound)" >&2
  exit 1
fi

if ! command -v nft >/dev/null 2>&1 && [ ! -x /usr/sbin/nft ]; then
  echo "unbound-lab: no nft binary (apt-get install nftables)" >&2
  exit 1
fi

unit=ctrlz-unbound.service
if [ ! -d /run/systemd/system ]; then
  echo "unbound-lab: no running systemd, which the restart test needs" >&2
  exit 1
fi
if systemctl cat "$unit" >/dev/null 2>&1; then
  echo "unbound-lab: $unit exists on this host; the lab does not touch a real node" >&2
  exit 1
fi

added=0
madeunit=0
oldport=$(sysctl -n net.ipv4.ip_unprivileged_port_start)
out=$(mktemp)
cleanup() {
  rm -f "$out"
  if [ "$madeunit" = 1 ]; then
    as_root systemctl stop "$unit" || true
    as_root rm -f "/run/systemd/system/$unit"
    as_root systemctl daemon-reload || true
  fi
  [ "$added" = 1 ] && as_root ip addr del "$addr/32" dev lo || true
  as_root sysctl -qw "net.ipv4.ip_unprivileged_port_start=$oldport" || true
}
trap cleanup EXIT

if ! ip -4 addr show dev lo | grep -q " $addr/"; then
  as_root ip addr add "$addr/32" dev lo
  added=1
fi
as_root sysctl -qw net.ipv4.ip_unprivileged_port_start=0

# It runs as another user than the test, as Unbound runs as another user than the agent.
madeunit=1
printf '[Service]\nUser=nobody\nExecStart=/bin/sleep 900\n' | as_root tee "/run/systemd/system/$unit" >/dev/null
as_root systemctl daemon-reload
as_root systemctl start "$unit"

status=0
go test -tags=unboundlab -run '^(TestInjectionLab|TestRestartSeenLab|TestHealthProbeLab|TestUnitsOnRealSystemdLab|TestHostFilterRealNftLab|TestResendLab)$' -count=1 -v -timeout 10m ./internal/agent/unbound ./internal/pkgcheck ./internal/agent/hostcheck >"$out" 2>&1 || status=$?
cat "$out"
[ "$status" = 0 ] || { echo "unbound-lab: a test failed" >&2; exit 1; }
if grep -q -e '--- SKIP' -e 'no tests to run' "$out"; then
  echo "unbound-lab: a test skipped or did not run, which is a failure" >&2
  exit 1
fi
for t in TestInjectionLab TestInjectionLab/identified TestInjectionLab/free TestInjectionLab/control_without_private-address \
  TestRestartSeenLab TestUnitsOnRealSystemdLab TestHostFilterRealNftLab \
  TestResendLab TestResendLab/lost TestResendLab/twice \
  TestHealthProbeLab TestHealthProbeLab/no_root_zone TestHealthProbeLab/isolated_root_zone TestHealthProbeLab/wrong_trust_anchor \
  TestHealthProbeLab/fresh_root_zone TestHealthProbeLab/fresh_root_zone_with_a_wrong_digest \
  TestHealthProbeLab/control_without_the_built-in_zone; do
  grep -q -e "^ *--- PASS: $t " "$out" || { echo "unbound-lab: no pass reported for $t" >&2; exit 1; }
done

# NODE-DNS-1: what a real Unbound relays of a hostile authority's answer, and what the node's
# udp client pays to read it. Its own run, so that a failure names which of the two it is.
go test -tags=unboundlab -run '^TestHostileReplyLab$' -count=1 -v -timeout 10m ./internal/agent/unbound >"$out" 2>&1 || status=$?
cat "$out"
[ "$status" = 0 ] || { echo "unbound-lab: the hostile reply test failed" >&2; exit 1; }
if grep -q -e '--- SKIP' -e 'no tests to run' "$out"; then
  echo "unbound-lab: the hostile reply test skipped or did not run, which is a failure" >&2
  exit 1
fi
for t in TestHostileReplyLab TestHostileReplyLab/HIP TestHostileReplyLab/addresses; do
  grep -q -e "^ *--- PASS: $t " "$out" || { echo "unbound-lab: no pass reported for $t" >&2; exit 1; }
done
echo "unbound-lab: ok"
