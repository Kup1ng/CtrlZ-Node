#!/bin/sh
# T-072 under the real systemd (internal/xray/systemd_xraylab_test.go, build tag ctrlz_xraylab): the packaged
# ctrlz-xray@.service, unchanged, runs the pinned Xray on the runner's own systemd, the Xray manager reads it
# with SystemdUnits, and the process is killed with SIGKILL and by its memory limit. The packaged
# ctrlz-xrayctl.service, unchanged, is started before there is a release list and must see every one that is
# renamed into place afterwards. Exits given by name run with port 53 closed to the uid ctrlz-xray by an nftables
# table of this script (internal/xray/exitnames_systemd_xraylab_test.go). Used by the job "xray lab" of the GitHub
# workflow, which fetches the binary.
#
# Needs: a running systemd, root or passwordless sudo, and CTRLZ_XRAY_BIN naming the pinned binary. It installs
# nftables when the host has no nft, and the units, the accounts and the paths of a node, so it is for a throwaway
# host: it refuses one that has any of the latter, and removes what it made of them on exit.
#
# A skip is a failure: the verdict is read from the test's own output, so a test that skipped, or never ran,
# cannot read as green.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"

as_root() {
  if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n "$@"; fi
}

bin=${CTRLZ_XRAY_BIN:-}
if [ -z "$bin" ] || [ ! -x "$bin" ]; then
  echo "xray-systemd-lab: CTRLZ_XRAY_BIN does not name the Xray binary" >&2
  exit 1
fi
if [ ! -d /run/systemd/system ]; then
  echo "xray-systemd-lab: no running systemd" >&2
  exit 1
fi
if systemctl cat ctrlz-xray@a.service >/dev/null 2>&1 || systemctl cat ctrlz-xrayctl.service >/dev/null 2>&1 ||
  id ctrlz-xray >/dev/null 2>&1 || id ctrlz-agent >/dev/null 2>&1 || getent group ctrlz-xrayctl >/dev/null 2>&1; then
  echo "xray-systemd-lab: this host has a ctrlz unit, account or group; the lab does not touch a real node" >&2
  exit 1
fi
for p in /etc/ctrlz /var/lib/ctrlz /usr/local/lib/ctrlz /usr/local/bin/ctrlz-node /run/ctrlz-xray-a /run/ctrlz-xray-b /run/ctrlz-xrayctl; do
  if [ -e "$p" ]; then
    echo "xray-systemd-lab: $p exists; the lab does not touch a real node" >&2
    exit 1
  fi
done

# The test of the exits by name closes port 53 with a table of its own.
if ! command -v nft >/dev/null 2>&1 && [ ! -x /usr/sbin/nft ]; then
  as_root apt-get update -qq
  as_root apt-get install -y -qq --no-install-recommends nftables
fi

unitfile=/run/systemd/system/ctrlz-xray@.service
ctlfile=/run/systemd/system/ctrlz-xrayctl.service
work=$(mktemp -d)
cleanup() {
  as_root systemctl stop ctrlz-xray@a.service ctrlz-xray@b.service ctrlz-xrayctl.service >/dev/null 2>&1 || true
  as_root nft delete table inet ctrlz_xraylab >/dev/null 2>&1 || true
  as_root rm -rf "$unitfile" "$ctlfile" /run/systemd/system.control/ctrlz-xray@a.service.d
  as_root systemctl daemon-reload || true
  as_root rm -rf /etc/ctrlz /var/lib/ctrlz /usr/local/lib/ctrlz /usr/local/bin/ctrlz-node /run/ctrlz-xray-a /run/ctrlz-xray-b /run/ctrlz-xrayctl
  as_root userdel ctrlz-xray >/dev/null 2>&1 || true
  as_root userdel ctrlz-agent >/dev/null 2>&1 || true
  as_root groupdel ctrlz-xrayctl >/dev/null 2>&1 || true
  rm -rf "$work"
}

# Built as the runner's user, so that the Go caches stay its own.
CGO_ENABLED=0 go build -o "$work/ctrlz-node" ./cmd/ctrlz-node
CGO_ENABLED=0 go test -c -tags ctrlz_xraylab -o "$work/xray.test" ./internal/xray

trap cleanup EXIT
as_root useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin ctrlz-xray
# ctrlz-xrayctl looks the agent's account up at its start: it is one of the two peers it answers.
as_root useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin ctrlz-agent
as_root groupadd --system ctrlz-xrayctl
# The paths of packaging/dirs.conf and tmpfiles/ctrlz.conf that the units and the slot files need. The test
# stands for the agent and for the upgrade as root, so the slot directory's group is what lets the unit read them.
as_root install -d -m 0755 /etc/ctrlz /etc/ctrlz/versions
as_root install -d -m 2750 -g ctrlz-xray /etc/ctrlz/xray
as_root install -d -m 0700 /var/lib/ctrlz
as_root install -d -m 0700 -o ctrlz-xray -g ctrlz-xray /run/ctrlz-xray-a /run/ctrlz-xray-b
as_root install -d -m 2750 -o ctrlz-xray -g ctrlz-xrayctl /run/ctrlz-xrayctl
as_root install -m 0755 "$work/ctrlz-node" /usr/local/bin/ctrlz-node
as_root install -m 0644 packaging/systemd/ctrlz-xray@.service "$unitfile"
as_root install -m 0644 packaging/systemd/ctrlz-xrayctl.service "$ctlfile"
as_root systemctl daemon-reload
systemctl --version | head -n 1

tests="TestSystemdLabEndsAreReadInTheWaitAndCounted TestSystemdLabUnreadEndsAreCountedByNRestarts TestSystemdLabControlServiceSeesEveryNewList TestSystemdLabExitsGivenByNameNeedNoHostResolver TestSystemdLabARestartOfTheAgentKeepsTheHealth"
re="^($(echo "$tests" | sed 's/ /|/g'))\$"
status=0
(cd internal/xray && as_root env CTRLZ_XRAY_BIN="$bin" CTRLZ_SYSTEMD_LAB=1 "$work/xray.test" \
  -test.run "$re" -test.v -test.count=1 -test.timeout 15m) >"$work/out" 2>&1 || status=$?
cat "$work/out"
[ "$status" = 0 ] || { echo "xray-systemd-lab: the test failed" >&2; exit 1; }
if grep -q -e '--- SKIP' -e 'no tests to run' "$work/out"; then
  echo "xray-systemd-lab: a test skipped or did not run, which is a failure" >&2
  exit 1
fi
for t in $tests; do
  grep -q -e "^--- PASS: $t " "$work/out" || { echo "xray-systemd-lab: no pass reported for $t" >&2; exit 1; }
done
echo "xray-systemd-lab: ok"
