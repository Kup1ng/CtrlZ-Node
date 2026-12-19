#!/usr/bin/env bash
# Builds the field tool for the six systems the owner uses, each one static
# (CGO_ENABLED=0), into ./dist-field. -trimpath keeps the build machine's paths out.
set -euo pipefail
cd "$(dirname "$0")/.."
out=dist-field
mkdir -p "$out"
for t in windows/amd64 windows/arm64 darwin/amd64 darwin/arm64 linux/amd64 linux/arm64; do
  os=${t%/*}
  arch=${t#*/}
  ext=""
  [ "$os" = windows ] && ext=".exe"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w" \
    -o "$out/ctrlz-field-$os-$arch$ext" ./cmd/ctrlz-field
  echo "built $out/ctrlz-field-$os-$arch$ext"
done
