#!/bin/sh
# The flood campaign of T-559 (internal/querypath/flood_lab_test.go and
# flood_cases_lab_test.go, flood_attack_lab_test.go and flood_count_lab_test.go): the node's query path, its two real Unbounds and its nftables
# table under floods of spoofed and proven sources, of a second tenant and of DoT, in
# recursive, upstream and hybrid mode, with forged replies, forbidden delegations, a limiting
# authority and FREE_IP on IPv6, and with the authorities cut off. It needs what scripts/unbound-lab.sh needs
# (an installed unbound and nft, root or passwordless sudo) and conntrack (apt-get install
# unbound nftables conntrack).
#
# Everything runs in a network namespace made for this run that holds the loopback interface
# and one wire to a second namespace, that of a client on another host: the lab's authorities
# sit on public-class addresses added to it, so nothing can leave the host, and the rules the
# lab loads are gone with the namespace.
#
# It takes about sixteen minutes (an estimate, not yet measured) and is bounded at twenty-five. The lines that start with FLOOD are
# its figures, one a case. A skip is a failure.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"

as_root() {
  if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n "$@"; fi
}

for tool in unbound nft conntrack ip unshare sysctl; do
  if ! command -v "$tool" >/dev/null 2>&1 && [ ! -x "/usr/sbin/$tool" ]; then
    echo "flood-lab: no $tool binary (apt-get install unbound nftables conntrack iproute2)" >&2
    exit 1
  fi
done

dir=$(mktemp -d)
# The namespace of the lab's far client is taken away by the test, and here when that was killed.
trap 'rm -rf "$dir"; as_root ip netns del ctrlz-flood-far >/dev/null 2>&1 || true' EXIT

# Built before the namespace, which has no network and is entered as root.
go test -c -tags=unboundlab -o "$dir/flood.test" ./internal/querypath

# shellcheck disable=SC2016 # the inner shell expands its own arguments
inner='
set -eu
PATH="$PATH:/usr/sbin:/sbin"
ip link set lo up
for a in 11.0.0.53 11.0.0.54 11.0.0.55 11.0.0.67 10.66.0.53 100.66.0.53 1.1.1.1; do ip addr add "$a/32" dev lo; done
# As the node installer sets it: the Unbounds port ranges lie above.
sysctl -qw net.ipv4.ip_local_port_range="10240 39999"
ulimit -n 65536
cd "$2"
CTRLZ_FLOOD_NETNS=1 exec timeout 25m "$1" -test.run "^TestFloodLab\$" -test.v -test.timeout 24m
'
status=0
as_root unshare --net -- sh -c "$inner" sh "$dir/flood.test" "$here/internal/querypath" >"$dir/out" 2>&1 || status=$?
cat "$dir/out"
echo "flood-lab: figures"
grep -o 'FLOOD case=.*' "$dir/out" || true
[ "$status" = 0 ] || { echo "flood-lab: the campaign failed (status $status)" >&2; exit 1; }
if grep -q -e '--- SKIP' -e 'no tests to run' "$dir/out"; then
  echo "flood-lab: the test skipped or did not run, which is a failure" >&2
  exit 1
fi
grep -q -e '^--- PASS: TestFloodLab ' "$dir/out" || { echo "flood-lab: no pass reported for TestFloodLab" >&2; exit 1; }
echo "flood-lab: ok"
