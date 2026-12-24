#!/bin/sh
# One shard of the Node's mutants (mutants.yaml, internal/mutant, tools/mutants of the repository). Each mutant is a small
# edit that breaks the product in the way a rule of the specs names; the test named for it must pass on the tree and fail on the
# broken one. SHARD_JSON is the matrix value of the job, a string "<part>/<of>": the ids are dealt round the parts by their
# place in the list, so the slow ones, which stand together in the file, do not land in one shard. shardrun judges the
# shard: every id it is given must be killed, none skipped and none missing.
set -eu
spec=${SHARD_JSON#\"}
spec=${spec%\"}
case $spec in
[1-9]/[1-9]) ;;
*)
  echo "::error::SHARD_JSON is not a part of the form 1/2"
  exit 1
  ;;
esac
part=${spec%/*}
of=${spec#*/}
# ci/ judges every branch, so a tree cut before the list existed passes, and says that nothing was judged.
if [ ! -f mutants.yaml ]; then
  echo "::warning::this tree has no mutants.yaml: no mutant was run"
  exit 0
fi
# Not in a pipe: a tool that fails to build or to read the list must fail the job.
ids=$(go run ./tools/mutants -list)
if [ -z "$ids" ]; then
  echo "::error::mutants.yaml lists no mutant"
  exit 1
fi
mine=$(printf '%s\n' "$ids" | awk -v part="$part" -v of="$of" 'NF && (NR - 1) % of == part - 1 { printf "%s\"%s\"", sep, $1; sep = "," }')
if [ -z "$mine" ]; then
  echo "::warning::fewer mutants than parts: none is left for part $spec"
  exit 0
fi
SHARD_JSON="{\"id\":\"node-mutants-$part\",\"ids\":[$mine],\"jobs\":2,\"timeout_minutes\":30}" go run ./.github/ci/shardrun mutants
