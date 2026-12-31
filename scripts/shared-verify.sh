#!/bin/sh
# Verifies this copy of shared against its CHECKSUMS, and against the Panel copy
# when the two repositories sit side by side. No logic here.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
panel="$here/../Ctrl Z Panel/shared"
if [ -d "$panel" ]; then
  go -C "$panel" run ./cmd/sharedtool verify "$panel" "$here/shared"
else
  go -C "$here/shared" run ./cmd/sharedtool verify "$here/shared"
fi
# CHECKSUMS only says the files are the ones that were synced. A generated
# vector file that was not regenerated passes that, so it is compared with a
# fresh run of its generator as well (SC 8a.10). One copy is enough: the
# verify above holds the other one to it.
exec go -C "$here/shared" run ./cmd/sharedtool failover-vectors --check "$here/shared/vectors/zone-failover.json"
