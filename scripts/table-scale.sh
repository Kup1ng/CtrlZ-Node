#!/bin/sh
# The scale test of T-519 (internal/catalog/scale_test.go): a New Domains table of 11,000,000
# names and the category table that repeats it, installed by the catalogue manager, opened as
# dns opens them, searched and swapped for a second version. It needs Linux (resident memory is
# read from /proc), about 2 GB of free disk in the temporary directory and 2 GB of memory.
#
# The lines that start with SCALE are its figures. It fails on the limits the test states:
# resident memory, heap, the p99 of a lookup and the time of an open.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
status=0
CTRLZ_SCALE=1 go test -count=1 -timeout 20m -v -run '^TestNewDomainsAtScale$' ./internal/catalog >"$dir/out" 2>&1 || status=$?
cat "$dir/out"
echo "table-scale: figures"
grep -o 'SCALE case=.*' "$dir/out" || true
[ "$status" = 0 ] || { echo "table-scale: the test failed (status $status)" >&2; exit 1; }
# The full size is what is judged: a run without it would pass on the answers alone.
grep -q -e 'SCALE case=memory names=11000000 ' "$dir/out" || { echo "table-scale: the test did not run at full size" >&2; exit 1; }
grep -q -e '^--- PASS: TestNewDomainsAtScale ' "$dir/out" || { echo "table-scale: no pass reported" >&2; exit 1; }
echo "table-scale: ok"
