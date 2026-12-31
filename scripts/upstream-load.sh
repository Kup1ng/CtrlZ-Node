#!/bin/sh
# The load test of T-551 (internal/resolve/load_test.go): the node's DoH and DoT upstream
# clients against servers on loopback that answer after 0, 20 and 60 ms, and the CPU a Plain
# query to a real Unbound costs (D52). It needs Linux, an installed unbound (apt-get install
# unbound), no root and no network.
#
# It takes about ten minutes. The lines that start with LOAD are its figures: one a window
# (kind, delay, account mark, rate) and one for the Plain query. It fails on the limits the test states up to
# 4,000 queries a second; above that it only records. A skip is a failure.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"

if ! command -v unbound >/dev/null 2>&1 && [ ! -x /usr/sbin/unbound ]; then
  echo "upstream-load: no unbound binary (apt-get install unbound)" >&2
  exit 1
fi

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
status=0
go test -tags=loadtest -count=1 -timeout 20m -v -run '^(TestUpstreamLoad|TestPlainToUnboundCPU)$' ./internal/resolve >"$dir/out" 2>&1 || status=$?
cat "$dir/out"
echo "upstream-load: figures"
grep -E -o 'LOAD(CPU)? kind=.*' "$dir/out" || true
[ "$status" = 0 ] || { echo "upstream-load: the test failed (status $status)" >&2; exit 1; }
if grep -q -e '--- SKIP' -e 'no tests to run' "$dir/out"; then
  echo "upstream-load: a test skipped or did not run, which is a failure" >&2
  exit 1
fi
for t in TestUpstreamLoad TestPlainToUnboundCPU; do
  grep -q -e "^--- PASS: $t " "$dir/out" || { echo "upstream-load: no pass reported for $t" >&2; exit 1; }
done
echo "upstream-load: ok"
