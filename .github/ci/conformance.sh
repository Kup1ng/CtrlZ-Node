#!/bin/sh
# The job "conformance" (T-552, Plan.md D54): the whole of scripts/conformance.sh, so a bump of a DNS transport or upstream
# library is judged on its own commit. One half of what D54 needs for the lighter review; the other is in p4-nodes 11.4. unbound comes from the runner's Ubuntu 24.04 archive, govulncheck from
# install-tools.sh. Only the two lab parts (SC 8a.10 faults and no-egress, which wait for the lab of T-412) may be skipped.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
sh "$here/scripts/go-pin-check.sh"
# This folder is laid over every branch. A tree from before the fix of T-552 has no skip-rule step, and its script fails on a
# healthy build, so there is nothing to judge. On main and on a bump a green job that judged nothing would be a false proof.
if ! grep -q '^steps=.skip-rule' "$here/scripts/conformance.sh"; then
  echo "conformance job: this tree has the script from before the fix of T-552, nothing was judged"
  case "${GITHUB_REF_NAME:-}" in main | ci/bump* | ci/conform*) exit 1 ;; esac
  exit 0
fi
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq --no-install-recommends unbound nftables
dpkg-query -W -f='unbound package: ${Package} ${Version}\n' unbound
# The package starts its own service on port 53 of loopback; the test starts the process it needs itself.
sudo systemctl disable --now unbound.service 2>/dev/null || true
sh "$here/.github/ci/install-tools.sh"
PATH="$(go env GOPATH)/bin:$PATH"
export PATH
export CONFORMANCE_OUT="${RUNNER_TEMP:?}/conformance"
mkdir -p "$CONFORMANCE_OUT"
rc=0
sh "$here/scripts/conformance.sh" || rc=$?
if [ "$rc" != 0 ]; then
  for f in "$CONFORMANCE_OUT"/*.log; do echo "== $f"; tail -n 120 "$f"; done
  exit "$rc"
fi
# The script passes when a step is skipped for want of a tool; on this runner only the two lab parts may be.
if grep '^SKIPPED' "$CONFORMANCE_OUT/results" | grep -v -e '^SKIPPED faults' -e '^SKIPPED no-egress'; then
  echo "conformance job: a step that can run here was skipped" >&2
  exit 1
fi
echo "conformance: done"
