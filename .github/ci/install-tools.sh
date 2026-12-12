#!/bin/sh
# Installs gitleaks and govulncheck at the exact versions of the development machine.
# Run from anywhere; `go install pkg@version` is done from a temp directory so that it
# never reads the module of the checkout.
set -eu
GITLEAKS_VERSION=v8.30.1
GOVULNCHECK_VERSION=v1.9.0
cd "${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
# A network error between the runner and proxy.golang.org or sum.golang.org is tried again: an
# HTTP/2 stream reset while reading the checksum database reddened static once (Panel run
# 48790934366). Every try verifies the checksums in full, so a real mismatch still fails.
goinst() {
  n=1
  until go install "$1"; do
    [ "$n" -lt 3 ] || return 1
    echo "install-tools: go install $1 failed (try $n of 3), trying again" >&2
    n=$((n + 1))
    sleep $((n * 10))
  done
}
goinst "github.com/zricethezav/gitleaks/v8@$GITLEAKS_VERSION"
goinst "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION"
# A later step of the same job finds the tools without a path of its own.
[ -z "${GITHUB_PATH:-}" ] || echo "$(go env GOPATH)/bin" >> "$GITHUB_PATH"
echo "install-tools: ok"
