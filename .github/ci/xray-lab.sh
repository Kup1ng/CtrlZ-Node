#!/bin/sh
# The job "xray lab" (docs/specs/p4b-proxy.md 15.6; T-030, T-072, T-073, T-074; Plan.md D69): the Node's Xray fault tests
# against the real pinned binary. The release is fetched from github.com over https and checked against its pinned SHA-256
# and against the release's own .dgst file, the same pin as xray-check.sh and the Panel's xray-corpus.sh (a bump of the
# release changes the three files in one commit). Then the tests behind the build tag ctrlz_xraylab run with
# CTRLZ_XRAY_BIN set; with the variable set a skip is a failure, so a test that never ran cannot read as green.
# The Go tests need no systemd and no container: they use loopback addresses (127.0.0.0/8 is all the host's own) and a
# temporary directory. Two of them end a socket of another process and drop packets with nftables, so they alone run as root.
# scripts/xray-systemd-lab.sh, where the tree has it, is the one part that uses the runner's systemd (T-072).
# The job uses sudo for that script, to put two public IPv4 addresses and one IPv6 address on lo and to let a test
# bind port 80: the cases where the direct outbound must dial need an address its rules allow, and a runner has none (T-057, T-528).
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
sh "$here/scripts/go-pin-check.sh"

tag=v26.11.9
asset=Xray-linux-64.zip
# The value GitHub shows for the asset of the release (read 2026-11-25 with the API) and the one in the release's .dgst file.
zip_sha256=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82

work=$(mktemp -d)
base="https://github.com/XTLS/Xray-core/releases/download/$tag"
curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors -o "$work/$asset" "$base/$asset"
curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors -o "$work/$asset.dgst" "$base/$asset.dgst"
echo "xray-lab: fetched $asset ($(wc -c <"$work/$asset") bytes) and its .dgst"
echo "$zip_sha256  $work/$asset" | sha256sum -c -
if ! grep -qi "$zip_sha256" "$work/$asset.dgst"; then
  echo "xray-lab: the release's .dgst file does not carry the pinned SHA-256; it says:" >&2
  cat "$work/$asset.dgst" >&2
  exit 1
fi

mkdir "$work/bin"
unzip -q -o "$work/$asset" xray -d "$work/bin"
chmod +x "$work/bin/xray"
bin="$work/bin/xray"
"$bin" version | head -n 1

# A binary that cannot refuse would make every refusal test of the lab meaningless: an outbound protocol
# Xray does not know must make `run -test` exit non-zero.
printf '%s\n' '{"outbounds":[{"protocol":"ctrlz-no-such-protocol"}]}' >"$work/bad.json"
if "$bin" run -test -c "$work/bad.json" >"$work/bad.log" 2>&1; then
  echo "xray-lab: xray run -test accepted an unknown outbound protocol, so its acceptance proves nothing:" >&2
  cat "$work/bad.log" >&2
  exit 1
fi
echo "xray-lab: xray run -test refuses a bad config"

# Every test of the lab, by package. A name that is missing from a log fails the job, so a renamed or deleted test cannot
# leave the lab green with fewer tests than it has.
tests_xray="TestLabSigkillRecoversFromTheSlotFile TestLabThirdEndPutsTheLastGoodFragmentBack TestLabRefusedConfigKeepsTheLastGood TestLabLiveApplyWithoutARestart TestLabBlueGreenUpgradeAndRollback"
tests_resolve="TestXrayLabDoHThroughALocation TestXrayLabOtherKindsStayRefused"

cd "$here"
# This folder is laid over every branch, so the names below join only where their files exist.
tests_dns=""
if [ -f internal/dns/p4b_xraylab_test.go ]; then
  tests_dns="TestXrayLabProxyReachesTheServerThroughXray TestXrayLabProxyDialsAnIranianAddressDirect"
fi
if [ -f internal/dns/locdown_xraylab_test.go ]; then
  tests_dns="${tests_dns:+$tests_dns }TestXrayLabADownLocationShowsThePageUntilItIsBack"
fi
tests_proxy=""
if [ -f internal/proxy/loop_xraylab_test.go ]; then
  tests_proxy="TestLabALoopThroughARealExitIsStopped"
fi
if [ -f internal/proxy/slow_xraylab_test.go ]; then
  tests_proxy="${tests_proxy:+$tests_proxy }TestLabASlowPlainPageIsAnsweredThroughARealExit"
fi
if [ -f internal/xray/exits_xraylab_test.go ]; then
  tests_xray="$tests_xray TestLabRemovedExitLeavesTheRunningProcess TestLabRemovalPastItsLimitStartsTheSlotAgain TestLabRejectedEditKeepsTheRunningExitAndIsTriedAgain TestLabRejectedStatefulEditIsTriedAgain TestLabRemovalTheAPIDidNotAnswerIsNotForgotten TestLabDeadAPIBesideALiveProxyIsReplaced"
fi
if [ -f internal/xray/direct_xraylab_test.go ]; then
  tests_xray="$tests_xray TestXrayLabDirectRefusesPrivateTargets TestXrayLabDirectRefusesPublicIPv6 TestXrayLabDirectDialsPublicAddressesOnly"
  sudo ip addr add 11.255.0.1/32 dev lo
  sudo ip addr add 11.255.0.2/32 dev lo
  sudo ip -6 addr add 2a00:ffff::1/128 dev lo nodad
  sudo sysctl -q -w net.ipv4.ip_unprivileged_port_start=80
  export CTRLZ_LAB_PUBLIC_ADDRS=11.255.0.1,11.255.0.2 CTRLZ_LAB_PUBLIC_ADDR6=2a00:ffff::1
fi
if [ -f internal/proxy/gone_xraylab_test.go ]; then
  tests_proxy="${tests_proxy:+$tests_proxy }TestLabAGoneClientEndsTheSitesConnectionThroughARealExit TestLabAHalfClosedDownloadArrivesWholeThroughARealExit"
fi
if [ -f internal/xray/pass_xraylab_test.go ]; then
  tests_xray="$tests_xray TestLabTheHeartbeatShowsAConfigWhileThePassGoesOn"
fi
# SOCK_DESTROY and the packet filter need CAP_NET_ADMIN.
tests_root=""
if [ -f internal/xray/stalled_xraylab_test.go ]; then
  tests_root="TestLabAnUploadThatStalledOutlivesItsLegAndIsEnded TestTheKernelEndsAStalledUpload"
  command -v nft >/dev/null 2>&1 || {
    sudo apt-get update -qq
    sudo apt-get install -y -qq --no-install-recommends nftables
  }
fi
export CTRLZ_XRAY_BIN="$bin"
status=0
# run PKG NAMES [WRAPPER]: a wrapper is what go test starts the test binary with.
run() {
  pkg=$1
  names=$2
  as=${3:-}
  re="^($(echo "$names" | sed 's/ /|/g'))\$"
  log="$work/$(echo "$pkg" | tr '/.' '__')${as:+-root}.log"
  # One test at a time on a shared runner: each starts real Xray processes and binds ports of 127.0.0.20 and 127.0.0.21.
  go test ${as:+-exec "$as"} -tags ctrlz_xraylab -count=1 -p 1 -parallel 1 -timeout 20m -run "$re" -v "$pkg" >"$log" 2>&1 || status=$?
  cat "$log"
  for n in $names; do
    if grep -q -- "--- SKIP: $n" "$log"; then
      echo "xray-lab: $n skipped; with CTRLZ_XRAY_BIN set a skip is a failure" >&2
      status=1
    elif ! grep -q -- "--- PASS: $n" "$log"; then
      echo "xray-lab: $n did not pass" >&2
      status=1
    fi
  done
}
run ./internal/xray "$tests_xray"
run ./internal/resolve "$tests_resolve"
[ -z "$tests_root" ] || run ./internal/xray "$tests_root" "sudo -E"
[ -z "$tests_dns" ] || run ./internal/dns "$tests_dns"
[ -z "$tests_proxy" ] || run ./internal/proxy "$tests_proxy"
# T-072 under the runner's own systemd: the packaged unit, killed for real. The script judges its own tests, a skip included.
if [ -f scripts/xray-systemd-lab.sh ]; then
  CTRLZ_XRAY_BIN="$bin" sh scripts/xray-systemd-lab.sh || status=1
fi
if [ "$status" -ne 0 ]; then
  echo "xray-lab: failed" >&2
  exit 1
fi
echo "xray-lab: done"
