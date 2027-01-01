#!/bin/sh
# The jobs "proxy uids", "proxy load", "proxy attacks" and "proxy faults" of load.yml: the lab of docs/specs/p4b-proxy.md 15.2,
# 15.4 (G7), 15.6 and 15.7 (T-404, T-057, T-368); "proxy uids" is a job of ci.yml too. scripts/proxy-lab.sh of the repository makes a node of the runner, with the
# packaged units and the pinned Xray, and judges one part of the lab. This file fetches that Xray: the same release and pin as
# xray-lab.sh, xray-check.sh and the Panel's xray-corpus.sh, so a bump of the release changes the four files in one commit.
#
# Usage: sh .github/ci/proxy-lab.sh <uids|load|attacks|faults>
#
# A part is proven only by the line "proxy-lab: <part> ok" of the repository's script: a branch without that script passes with
# a sentence that says nothing was judged.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
"$here/scripts/go-pin-check.sh"
part=${1:?part}
if [ ! -f "$here/scripts/proxy-lab.sh" ]; then
  echo "::warning::this branch has no scripts/proxy-lab.sh: nothing of the part $part was judged"
  exit 0
fi

tag=v26.11.9
asset=Xray-linux-64.zip
# The value GitHub shows for the asset of the release (read 2026-11-25 with the API) and the one in the release's .dgst file.
zip_sha256=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82

work=$(mktemp -d)
base="https://github.com/XTLS/Xray-core/releases/download/$tag"
curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors -o "$work/$asset" "$base/$asset"
curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors -o "$work/$asset.dgst" "$base/$asset.dgst"
echo "proxy-lab: fetched $asset ($(wc -c <"$work/$asset") bytes) and its .dgst"
echo "$zip_sha256  $work/$asset" | sha256sum -c -
if ! grep -qi "$zip_sha256" "$work/$asset.dgst"; then
  echo "proxy-lab: the release's .dgst file does not carry the pinned SHA-256; it says:" >&2
  cat "$work/$asset.dgst" >&2
  exit 1
fi

mkdir "$work/bin"
unzip -q -o "$work/$asset" xray -d "$work/bin"
chmod +x "$work/bin/xray"
bin="$work/bin/xray"
"$bin" version | head -n 1
# mktemp makes the directory for its owner alone, and the lab starts Xray under the accounts of the node.
chmod 0755 "$work" "$work/bin"

cd "$here"
export CTRLZ_XRAY_BIN="$bin"
sh "$here/scripts/proxy-lab.sh" "$part"
