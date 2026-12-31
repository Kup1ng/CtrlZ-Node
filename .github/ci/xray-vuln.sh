#!/bin/sh
# The job "xray vuln" (srvtest-p6 step 16; docs/specs/p4b-proxy.md 7.1; Plan.md D69): the govulncheck record of the pinned Xray
# binary. The bundle build (install-p6/xray/x-build-sign.sh) refuses until a record of `govulncheck -mode=binary` on bin/xray is
# pinned, and the vulnerability database is not fetched on the owner's computer, so the scan runs here and the orchestrator takes
# the text out of the job log.
#
# What it does, in this order, and refuses (exit 1, a word at the start of the line) at the first thing that is not as pinned:
#   1. fetches the release archive of the tag from github.com over https and checks its size and SHA-256 (the pin of xray-check.sh
#      and xray-lab.sh; the release's .dgst file is not fetched again, the hash is the pin);
#   2. takes out the one entry `xray` and checks its size and SHA-256 (the BIN_SHA256 of install-p6/xray/pins.env);
#   3. runs govulncheck (installed by the step before, at the version of install-tools.sh) with -mode=binary on it;
#   4. builds the record file in the exact format the gate of x-build-sign.sh reads (vuln_gate) and prints it between two marker
#      lines, then its sha256 and the same bytes in base64 between two more.
# A finding is the data and is not a failure. govulncheck v1.9.0 (internal/scan/errors.go, text.go) exits:
#   0  no vulnerability whose symbol the binary contains (the output may still say that imported packages or required modules
#      have findings; those carry no "Vulnerability #N:" line at the default scan level and the gate does not count them);
#   3  at least one vulnerable symbol is in the binary: "Vulnerability #N:" blocks (errVulnerabilitiesFound);
#   2  a usage error (a flag, or a path that is not a file); 1 anything else (the database cannot be read, the file is not a Go
#      binary), and a signal is 128 or more.
# 0 and 3 are results; every other code fails the job, and so does an output that contradicts its exit code.
set -eu

die() {
  echo "xray-vuln: $*" >&2
  exit 1
}

here=$(cd "$(dirname "$0")/../.." && pwd)
sh "$here/scripts/go-pin-check.sh"

# The pins. The archive is the one of xray-check.sh and xray-lab.sh; the binary values are install-p6/xray/pins.env.
tag=v26.11.9
asset=Xray-linux-64.zip
zip_sha256=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82
zip_size=16754078
bin_sha256=e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d
bin_size=35434620

sha() { sha256sum "$1" | cut -d ' ' -f 1; }
size() { wc -c <"$1" | tr -d ' '; }

work=$(mktemp -d)
base="https://github.com/XTLS/Xray-core/releases/download/$tag"

# ---- 1. the archive
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --retry-all-errors -o "$work/$asset" "$base/$asset" || die "ARCHIVE_FETCH_FAILED $base/$asset"
[ "$(size "$work/$asset")" = "$zip_size" ] || die "ARCHIVE_SIZE_DIFFERS $(size "$work/$asset") bytes, pinned $zip_size"
got=$(sha "$work/$asset")
[ "$got" = "$zip_sha256" ] || die "ARCHIVE_HASH_DIFFERS $got, pinned $zip_sha256"
echo "xray-vuln: ARCHIVE_SHA256_OK $got ($zip_size bytes)"

# ---- 2. the binary, and only the binary
[ "$(unzip -Z1 "$work/$asset" | grep -c -x -F xray || true)" = 1 ] || die ARCHIVE_LISTING_UNEXPECTED
mkdir "$work/bin"
unzip -q -o "$work/$asset" xray -d "$work/bin" || die EXTRACT_FAILED
[ "$(ls -A "$work/bin" | wc -l | tr -d ' ')" = 1 ] || die EXTRACT_NOT_ONE_FILE
bin=$work/bin/xray
# unzip can make a link from a zip entry; the scan must read the bytes that were hashed.
[ -f "$bin" ] && [ ! -L "$bin" ] || die BIN_NOT_REGULAR
[ "$(size "$bin")" = "$bin_size" ] || die "BIN_SIZE_DIFFERS $(size "$bin") bytes, pinned $bin_size"
got=$(sha "$bin")
[ "$got" = "$bin_sha256" ] || die "BIN_HASH_DIFFERS $got, pinned $bin_sha256"
echo "xray-vuln: BIN_SHA256_OK $got ($bin_size bytes)"

# ---- 3. the scan
PATH="$(go env GOPATH)/bin:$PATH"
export PATH
command -v govulncheck >/dev/null 2>&1 || die GOVULNCHECK_NOT_INSTALLED
want=$(sed -n 's/^GOVULNCHECK_VERSION=//p' "$here/.github/ci/install-tools.sh")
[ -n "$want" ] && [ "$(printf '%s\n' "$want" | wc -l | tr -d ' ')" = 1 ] || die GOVULNCHECK_PIN_UNREADABLE

out=$work/govulncheck.out
err=$work/govulncheck.err
rc=0
# -show version puts the scanner version and the time of the database at the head of the very same run, so the record cannot
# name a database other than the one that judged the binary (a separate -version call could).
govulncheck -mode=binary -show version "$bin" >"$out" 2>"$err" || rc=$?
cat "$err" >&2
case $rc in
  0 | 3) ;;
  *)
    echo "--- govulncheck output (exit $rc) ---" >&2
    cat "$out" >&2
    die "GOVULNCHECK_ERROR exit $rc (1: the scan or the database could not be read, 2: usage; only 0 and 3 are results)"
    ;;
esac
[ -s "$out" ] || die GOVULNCHECK_OUTPUT_EMPTY
cr=$(printf '\r')
! grep -q "$cr" "$out" || die GOVULNCHECK_OUTPUT_HAS_CR

# The block at the head (up to the first blank line) is what -show version prints; the record's govulncheck line is made of it.
head_block=$(awk 'NF == 0 { exit } { print }' "$out")
field() { printf '%s\n' "$head_block" | sed -n "s/^$1: //p"; }
one() { [ -n "$1" ] && [ "$(printf '%s\n' "$1" | wc -l | tr -d ' ')" = 1 ]; }
scanner=$(field Scanner)
db=$(field DB)
dbtime=$(field 'DB updated')
one "$scanner" || die "VERSION_BLOCK_UNEXPECTED no single Scanner line"
one "$db" || die "VERSION_BLOCK_UNEXPECTED no single DB line"
one "$dbtime" || die "VERSION_BLOCK_UNEXPECTED no single DB updated line (the database time could not be read)"
[ "$scanner" = "govulncheck@$want" ] || die "GOVULNCHECK_VERSION_DIFFERS $scanner, install-tools.sh pins $want"
[ "$db" = https://vuln.go.dev ] || die "DB_UNEXPECTED $db"
info="$scanner, go $(go env GOVERSION), database $db updated $dbtime"

# ---- 4. the record: the lines the gate counts (vuln_gate of x-build-sign.sh), then the whole output of the scan
rec=$work/record.txt
{
  printf 'govulncheck_mode: binary\n'
  printf 'binary_sha256: %s\n' "$bin_sha256"
  printf 'govulncheck: %s\n' "$info"
  cat "$out"
} >"$rec"
# The file ends in a line feed, whatever the scanner ended with.
[ -z "$(tail -c 1 "$rec")" ] || printf '\n' >>"$rec"

# The gate's own counts, made here first, so a record the gate would refuse is refused before anyone copies it.
cnt() { grep -c "$@" "$rec" || true; }
[ "$(cnt -x -F "binary_sha256: $bin_sha256")" = 1 ] && [ "$(cnt -E '^binary_sha256: ')" = 1 ] || die RECORD_BINARY_LINE_NOT_ONE
[ "$(cnt -x -F 'govulncheck_mode: binary')" = 1 ] || die RECORD_MODE_LINE_NOT_ONE
[ "$(cnt -E '^govulncheck: ')" = 1 ] || die RECORD_VERSION_LINE_NOT_ONE
[ "$(cnt -E '^accepted_in: ')" = 0 ] || die RECORD_HAS_ACCEPTED_LINE
nf=$(cnt -E '^Vulnerability #[0-9]+:')
nv=$(cnt -x -F 'No vulnerabilities found.')
if [ "$rc" = 0 ]; then
  [ "$nf" = 0 ] && [ "$nv" = 1 ] || die "OUTPUT_CONTRADICTS_EXIT exit 0 with $nf finding block(s) and $nv 'No vulnerabilities found.' line(s)"
  hint=CLEAN
else
  [ "$nf" -ge 1 ] && [ "$nv" = 0 ] || die "OUTPUT_CONTRADICTS_EXIT exit 3 with $nf finding block(s) and $nv 'No vulnerabilities found.' line(s)"
  hint=FINDINGS
fi

rec_sha=$(sha "$rec")
rec_bytes=$(size "$rec")
rec_lines=$(wc -l <"$rec" | tr -d ' ')

# A line of the record that starts with two colons would be read by the runner as a workflow command; stop-commands switches
# that reading off for the lines in between, with a token that nothing in the record can know in advance.
token=$(od -An -N 16 -tx1 /dev/urandom | tr -d ' \n')
echo "::stop-commands::$token"
echo "===== XRAY-VULN-RECORD BEGIN $tag ====="
cat "$rec"
echo "===== XRAY-VULN-RECORD END ====="
echo "::$token::"
echo "XRAY_VULN_RECORD_SHA256 $rec_sha BYTES $rec_bytes LINES $rec_lines FINDING_BLOCKS $nf GOVULNCHECK_EXIT $rc VERDICT_HINT $hint"
# The same bytes again, in a form that no log prefix, trailing space or line ending can change.
echo "===== XRAY-VULN-RECORD-BASE64 BEGIN $tag ====="
base64 -w 76 "$rec"
echo "===== XRAY-VULN-RECORD-BASE64 END ====="
echo "xray-vuln: done (exit of govulncheck $rc, $nf finding block(s), $hint)"
