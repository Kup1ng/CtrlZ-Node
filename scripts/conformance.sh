#!/bin/sh
# The conformance suite of the Node (p4-nodes 11.4, Plan.md T-552 and D54).
#
# What it is for. Plan.md D54 gives a bump of a DNS transport or upstream client library (miekg/dns,
# quic-go, dnsproxy upstream, Go) that changes none of our code a reduced review. A pass of this suite
# is one half of what that needs and is never enough alone (see "What it is not" below).
# So the suite judges what a library can break: the listeners on every transport (DoH3 included),
# the limits registry and the listener settings walk, the query path end to end, the upstream
# clients, the telemetry queues, the injection test against a real Unbound, and the built binary's
# vulnerabilities and licences.
#
# Which packages. Every package a program under cmd/ is built from that imports miekg/dns, quic-go or
# dnsproxy in a file that is not a test. Some are named in a step below and the step "importers"
# computes the rest. Each case of spec 11.4 and the test that covers it is in the table there.
#
# What it is not. Spec 11.4 says "in the lab topology". Two parts need the lab VMs of T-412 and
# cannot run on one machine: the SC 8a.10 fault tests and no-egress. They are printed as SKIPPED with
# their open Plan.md rows, and the verdict says so: "PASS (the skipped parts did not run ...)" is the
# best one machine can give. It does not switch D54 on. Every bump stays Full until T-552, T-074,
# T-540, T-541, T-357 and T-362 are all closed, and after that a bump takes the reduced review only
# when this suite and the lab's fault and no-egress steps are both green on the bump's own commit.
#
#   scripts/conformance.sh            run every step that can run here
#   scripts/conformance.sh --list     print the steps and what each runs, and run nothing
#   scripts/conformance.sh --only registry,licences    run only the named steps (a bump is judged on
#                                     the full run; --only is for debugging the suite itself)
#
# The log of a green run. A step that passed prints its own "conformance:" lines of what ran: the
# versions of Go and of the three libraries in the built binary, every package go test reports as
# passed, the computed importer list and every accepted skip. A reviewer of a bump reads them in the
# job log; the step logs stay on the runner. A run of less than the whole suite (CONFORMANCE_RUN,
# --only, or a GOFLAGS flag not known to be harmless) ends in a "NARROWED" line in place of a verdict.
#
# Exit status: 0 when every step that ran passed, 1 when one failed, 2 on a bad argument. A SKIPPED
# step never fails the run and is never counted as passed.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"
gobin=$(go env GOPATH)/bin
out=${CONFORMANCE_OUT:-$(mktemp -d)}
mkdir -p "$out"
# Absolute, because step_skip_rule runs go test from a directory of its own.
out=$(cd "$out" && pwd)
bin="$out/ctrlz-node"

# name|description|command. The go test steps run whole packages on purpose: a transport library
# breaks tests nobody listed by name.
steps='skip-rule|self-test: an unlisted skip fails a test step, a listed one passes|step_skip_rule
build|the release binary builds|step_build
registry|L13 registry walk with DoH3, limiter and listener settings walks (N5, T-017)|step_test ./internal/dns/limits
transports|e2e of every transport, T-001 to T-004, T-548, T-549, listener behaviour, wire check, DoH SNI refusal|step_test ./internal/dns/listen ./internal/dns/wiresafe ./internal/dnsrole
query-path|query path end to end, T-009, T-011, local blob answers, nothing cached from a broken record, cookies, golden vectors|step_test ./internal/dns ./internal/dns/cookie ./internal/policy ./internal/querypath
upstreams|upstream clients and admission pinned across a dnsproxy bump, T-550 (N6)|step_test ./internal/resolve
queues|activity and counter queues bounded, drops counted, hub slow|step_test ./internal/telemetry ./internal/agent/telem
importers|every other package of a program that imports one of the libraries, computed from go list|step_importers
unbound|T-031 injection test and the upgrade health probe with a real Unbound (needs unbound and root or sudo)|step_unbound
vuln|govulncheck on the built binary|step_vuln
licences|licence scan of the modules in the built binary|step_licences'

# Parts that need the lab topology of T-412, named so that the output is honest.
skipped='faults|SC 8a.10 fault, failback, drain and split-brain tests|needs the lab topology (T-412): four VMs and a test recursive resolver; open rows T-074, T-540, T-541
no-egress|no-egress run of the node and of the whole install|needs the lab VMs with egress limited to the panel; open rows T-357, T-362'

# set -e does not apply to a step (the run loop tests its status), so each failure returns by hand.
step_build() {
  go build -o "$bin" ./cmd/ctrlz-node || return 1
  built_versions "$bin"
}

# built_versions <binary>: what the binary was built with, read from the binary and not from go.mod, so
# that the log proves the bumped version is the one that was judged. A replace of a library is printed
# on its line, since the version alone would then name code that was not built. A list with a library
# missing fails: it would read as a full one.
built_versions() {
  info=$(go version -m "$1") || return 1
  lines=$(printf '%s\n' "$info" | awk -F'\t' '
    NR == 1 { v = $0; sub(/^.*: /, "", v); print "go " v; next }
    $2 == "=>" { if (held != "") held = held " => " $3 " " $4; next }
    held != "" { print held; held = "" }
    $2 == "dep" && ($3 == "github.com/miekg/dns" || $3 == "github.com/quic-go/quic-go" || $3 == "github.com/AdguardTeam/dnsproxy") { held = $3 " " $4 }
    END { if (held != "") print held }
  ') || return 1
  printf '%s\n' "$lines" | sed 's/^/conformance: built with /'
  if [ "$(printf '%s\n' "$lines" | grep -c .)" != 4 ]; then
    echo "conformance: the binary does not list Go and all three libraries" >&2
    return 1
  fi
}

# passed_lines <step log>: the lines of a passed step that the job log must show. Only our own lines,
# which start a line; what a test logs is indented and is not repeated.
passed_lines() {
  grep -E '^conformance: (built with |ran |importers: |the other steps name |SKIPPED )' "$1" || true
}

# ran_lines <go test log>: one line for each package go test itself reports as passed, so that the job
# log proves what ran, and not only what a step asked for. The match is go test's own result line, "ok",
# two spaces and a tab, so that a test that prints a word "ok" is not taken for a package.
#
# An "ok" alone does not say that a test ran: with -list or -exec in GOFLAGS go test prints it for a
# package of which nothing ran. So a package counts only when a top-level "--- PASS:" line of -v came
# before its result line, and a log with such an "ok", or with no result line at all, fails.
ran_lines() {
  awk -F'\t' '
    /^--- PASS: / { passed = 1; next }
    $1 == "FAIL" { passed = 0; next }
    $1 == "ok  " {
      oks++
      if (!passed) { print "conformance: go test says ok for " $2 " and no test passed there"; bad = 1 }
      else if (!seen[$2]++) print "conformance: ran " $2
      passed = 0
    }
    END {
      if (!oks) { print "conformance: go test reported no package as passed"; bad = 1 }
      exit bad
    }
  ' "$1"
}

# narrowed_by: what makes this run less than the whole suite, or nothing. Such a run is for debugging
# the suite, and its last line must not read as the verdict of a bump. GOFLAGS is asked of go, since
# go env -w sets it as well as the environment does. It is judged by the flags that are known to change
# neither which tests run nor what is built, and every other one counts: -run has many spellings
# (-test.run, -list, -exec, -short), -tags builds another binary, and a later Go may add a flag.
narrowed_by() {
  by=""
  [ -z "${CONFORMANCE_RUN:-}" ] || by="$by CONFORMANCE_RUN"
  flags=$(go env GOFLAGS) || flags=unreadable
  # A word with a * is a word and not a list of files. This function is only run in a subshell.
  set -f
  for w in $flags; do
    case "$w" in
      -count=1 | -mod=readonly | -mod=mod | -modcacherw | -trimpath | -buildvcs=* | -p=*) ;;
      *) by="$by GOFLAGS"; break ;;
    esac
  done
  set +f
  [ -z "${only:-}" ] || by="$by --only"
  printf '%s' "${by# }"
}

# verdict <number of skipped steps>: the last line of a run in which nothing failed.
verdict() {
  by=$(narrowed_by)
  if [ -n "$by" ]; then
    echo "conformance: NARROWED by $by, not a verdict"
  elif [ "$1" != 0 ]; then
    echo "conformance: PASS (the skipped parts did not run; D54 stays off until T-552, T-074, T-540, T-541, T-357 and T-362 are closed, and then needs them green on the bump's own commit)"
  else
    echo "conformance: PASS"
  fi
}

# -p 2 and a timeout keep a hung test from holding a runner or a machine. CONFORMANCE_RUN, a go test -run
# expression, narrows the test steps for debugging the suite on a small machine; a verdict for a bump is
# never taken from a run that sets it.
#
# The run is -v so that a skipped test is seen. Some tests in these packages skip on purpose when a
# library bump changes what they pin (dnsproxy no longer quoting the DoH query, "revisit D66"): a skip
# there is the very signal this suite exists to give, and a plain "ok" would hide it. So every skipped
# test is printed with its reason, and the step fails unless the skip is an environment one of
# skip_is_environment or one of the named lab cases of skip_is_lab_case.
step_test() {
  run=""
  [ -z "${CONFORMANCE_RUN:-}" ] || run="-run $CONFORMANCE_RUN"
  log="$out/step-test.$$"
  rc=0
  # shellcheck disable=SC2086
  go test -v -count=1 -p 2 -timeout 20m $run "$@" >"$log" 2>&1 || rc=$?
  cat "$log"
  ran_lines "$log" || rc=1
  # A package with no test, or a -run that matches none, exits 0 and must not read as a pass.
  if grep -q -e 'no test files' -e 'no tests to run' "$log"; then
    echo "conformance: a package ran no test, which is a failure" >&2
    rc=1
  fi
  skips_judged "$log" || rc=1
  rm -f "$log"
  return "$rc"
}

# step_importers: the packages of the suite that no other step names. Ours are those of the Node module
# and of the shared module (tested here under the library versions of the Node's go.mod, which its own
# tests never see). The list is computed and not written down: the written one was nine packages short,
# and a package a later change adds joins by itself. A go list that fails, or finds no importer at all,
# fails the step, so a broken computation cannot read as "nothing to test".
step_importers() {
  list="$out/importers"
  go list -deps -f '{{if not .Standard}}{{.ImportPath}} {{join .Imports " "}}{{end}}' ./cmd/... >"$list.deps" || return 1
  awk '$1 ~ /^github\.com\/Kup1ng\// {
      for (i = 2; i <= NF; i++)
        if ($i ~ /^github\.com\/(miekg\/dns|quic-go\/quic-go|AdguardTeam\/dnsproxy)($|\/)/) { print $1; next }
    }' "$list.deps" >"$list.all" || return 1
  if [ ! -s "$list.all" ]; then
    echo "conformance: no package of ours imports a library, so the list is wrong" >&2
    return 1
  fi
  # What the other steps name, read from their commands so that the two cannot drift apart.
  named=$(echo "$steps" | awk -F'|' '$3 ~ /^step_test / { sub(/^step_test /, "", $3); print $3 }')
  # shellcheck disable=SC2086
  go list $named >"$list.named" || return 1
  # grep exits 1 when nothing is left, and above 1 on an error, which must not read as nothing left.
  rest=$(grep -v -x -F -f "$list.named" "$list.all") || [ $? = 1 ] || return 1
  if [ -z "$rest" ]; then
    echo "conformance: the other steps name every package that imports a library"
    return 0
  fi
  printf 'conformance: importers: %s\n' $rest
  # shellcheck disable=SC2086
  step_test $rest
}

# The skips that depend on the machine and say nothing about a library: no IPv6 loopback, no 127.0.0.2,
# the Windows-only guards of tests that need a unix socket or a symlink rename, and the one test of
# internal/upgrade that cannot fail a write as root. Anything else is a
# test that gave up, and the step fails on it by name. A reason is matched, not a test name, because
# the listener walk skips inside subtests whose names follow the transports.
skip_is_environment() {
  case "$1" in
    *"no IPv6 loopback here"* | *"cannot use 127.0.0.2 here"* | *"which is Linux"*) return 0 ;;
    *"root writes into a directory that is read-only for others"*) return 0 ;;
  esac
  return 1
}

# The golden vectors of shared/vectors that are written for a ctrlz_lab build skip in the release build
# this suite judges, by design. Two tests run them: internal/policy with the reference evaluator and
# internal/dns through the node's glue. They are named one by one, with the reason they print, as the CI
# runner does: another case, another test or another reason is a skip nobody has looked at. A new lab
# case in the vectors therefore fails this suite until it is added here.
skip_is_lab_case() {
  case "$1" in
    TestGoldenVectorsThroughTheGlue/pair-table-validate/ptv-050 | \
      TestGoldenVectorsThroughTheGlue/pair-table-validate/ptv-052 | \
      TestGoldenVectorsThroughTheGlue/pair-table-validate/ptv-053 | \
      TestGoldenVectors/pair-table-validate/ptv-050 | \
      TestGoldenVectors/pair-table-validate/ptv-052 | \
      TestGoldenVectors/pair-table-validate/ptv-053)
      [ "$2" = "a lab case, and this is not a lab build" ] && return 0
      ;;
  esac
  return 1
}

# skips_judged <go test -v log>: print every skipped test with its reason and return 1 when one of them
# is not listed above. In -v output a test's log lines ("file.go:N: reason") follow its "=== RUN" or
# "=== NAME" header and its "--- SKIP:" line comes later, so the reason is kept per test. The file is any
# .go file, not only a test file: a skip inside a helper such as shared/vectors/wiregroups.go is printed
# with the helper's name.
#
# Every "--- SKIP:" line is judged, parents too: go test does not pass a subtest's skip up, so a parent
# has that line only when it called Skip itself. The reason is taken at that line and dropped at the
# next "=== RUN" of the name, because two packages of one step may hold tests of the same name. The
# marker is looked for anywhere in a line: output without a newline can come before it.
skips_judged() {
  # set -e does not apply here (the caller tests the status), so a failed awk is caught by hand: an
  # empty list would read as "nothing skipped".
  list=$(awk '
    /^=== RUN / { cur = $3; delete reason[cur]; next }
    /^=== (NAME|CONT) / { cur = $3; next }
    /^ *[A-Za-z0-9_.-]+\.go:[0-9]+: / { r = $0; sub(/^ *[A-Za-z0-9_.-]+\.go:[0-9]+: /, "", r); reason[cur] = r; next }
    /--- SKIP: / { n = $0; sub(/.*--- SKIP: /, "", n); sub(/ .*/, "", n); print n "\t" reason[n] }
  ' "$1") || return 1
  [ -n "$list" ] || return 0
  bad="$out/skip-bad.$$"
  : >"$bad"
  tab=$(printf '\t')
  # printf and not echo: the echo of dash reads backslashes, and a reason with "\c" would cut the list.
  printf '%s\n' "$list" | while IFS="$tab" read -r name why; do
    if skip_is_environment "$why"; then
      echo "conformance: SKIPPED (environment) $name: $why" >&2
    elif skip_is_lab_case "$name" "$why"; then
      echo "conformance: SKIPPED (lab case) $name: $why" >&2
    else
      echo "conformance: SKIPPED $name: $why" >&2
      echo x >>"$bad"
    fi
  done
  if [ -s "$bad" ]; then
    rm -f "$bad"
    echo "conformance: a test skipped itself and the skip is not a listed one, which is a failure (a skip in these packages pins a library behaviour)" >&2
    return 1
  fi
  rm -f "$bad"
  return 0
}

# The self-test of the skip rule. The log format it depends on is decided by go test, so it runs the
# real step_test on a throwaway module instead of on a log written by hand: no module download, no
# Docker. The module skips from a non-test file (helper.go), which is where the shared vectors skip,
# and has a second package with a test of the same name, as two packages of one step may.
step_skip_rule() {
  mod="$out/skip-rule"
  rm -rf "$mod"
  mkdir -p "$mod/other"
  printf 'module skiprule\n\ngo 1.24\n' >"$mod/go.mod"
  cat >"$mod/helper.go" <<'GO'
package skiprule

import "testing"

func Skip(t *testing.T, why string) { t.Skip(why) }
GO
  cat >"$mod/skip_test.go" <<'GO'
package skiprule

import (
	"fmt"
	"os"
	"testing"
)

const lab = "a lab case, and this is not a lab build"

func vector(t *testing.T, why string, ids ...string) {
	t.Run("pair-table-validate", func(t *testing.T) {
		for _, id := range ids {
			t.Run(id, func(t *testing.T) { Skip(t, why) })
		}
	})
}

func TestGoldenVectors(t *testing.T) {
	switch os.Getenv("SKIP_CASE") {
	case "listed":
		vector(t, lab, "ptv-050", "ptv-052", "ptv-053")
		t.Run("as-root", func(t *testing.T) { t.Skip("root writes into a directory that is read-only for others") })
	case "reference-other-id":
		vector(t, lab, "ptv-054")
	}
}

func TestGoldenVectorsThroughTheGlue(t *testing.T) {
	switch os.Getenv("SKIP_CASE") {
	case "listed":
		vector(t, lab, "ptv-050", "ptv-052", "ptv-053")
		t.Run("loopback", func(t *testing.T) { t.Skip("no IPv6 loopback here") })
	case "other-id":
		vector(t, lab, "ptv-054")
	case "other-reason":
		vector(t, "the fixture is gone", "ptv-050")
	case "parent-own":
		vector(t, lab, "ptv-050")
		t.Skip("the library changed")
	}
}

func TestOther(t *testing.T) {
	switch os.Getenv("SKIP_CASE") {
	case "other-test":
		vector(t, lab, "ptv-050")
	case "unlisted-helper":
		Skip(t, "the library changed")
	case "unlisted-test-file", "same-name":
		t.Skip("the library changed")
	case "silent-skip":
		t.Log("no IPv6 loopback here")
	case "glued":
		// Output with no newline, so that the SKIP marker does not start its line.
		t.Cleanup(func() { fmt.Print("partial ") })
		t.Skip("the library changed")
	}
}
GO
  cat >"$mod/other/other_test.go" <<'GO'
package other

import (
	"os"
	"testing"
)

func TestOther(t *testing.T) {
	switch os.Getenv("SKIP_CASE") {
	case "same-name":
		t.Log("no IPv6 loopback here")
	case "silent-skip":
		t.SkipNow()
	}
}
GO
  glue=TestGoldenVectorsThroughTheGlue/pair-table-validate
  lab="a lab case, and this is not a lab build"
  wrong=""
  # skip_case <case> <wanted status, 0 or 1> <line the judge must print>...
  # The lines are checked as well as the status, so a case cannot pass on a compile error or because
  # the reason was lost on the way.
  skip_case() {
    c=$1
    want=$2
    shift 2
    got=0
    (
      cd "$mod"
      export SKIP_CASE="$c" GOWORK=off GOFLAGS=
      CONFORMANCE_RUN=""
      step_test ./...
    ) >"$out/skip-rule.$c.log" 2>&1 || got=1
    ok=1
    [ "$got" = "$want" ] || ok=0
    for line in "$@"; do
      grep -q -x -F -e "conformance: $line" "$out/skip-rule.$c.log" || ok=0
    done
    if [ "$ok" = 1 ]; then
      echo "skip-rule: ok $c"
    else
      # Short on purpose: the run loop shows only the tail of this step's log.
      echo "skip-rule: FAILED $c (status $got, wanted $want), the end of its log:" >&2
      tail -n 4 "$out/skip-rule.$c.log" >&2
      wrong="$wrong $c"
    fi
  }
  # listed: catches the reason read from *_test.go only, which loses a helper's reason.
  skip_case listed 0 \
    "SKIPPED (lab case) $glue/ptv-050: $lab" \
    "SKIPPED (lab case) $glue/ptv-052: $lab" \
    "SKIPPED (lab case) $glue/ptv-053: $lab" \
    "SKIPPED (environment) TestGoldenVectorsThroughTheGlue/loopback: no IPv6 loopback here" \
    "SKIPPED (lab case) TestGoldenVectors/pair-table-validate/ptv-050: $lab" \
    "SKIPPED (lab case) TestGoldenVectors/pair-table-validate/ptv-052: $lab" \
    "SKIPPED (lab case) TestGoldenVectors/pair-table-validate/ptv-053: $lab" \
    "SKIPPED (environment) TestGoldenVectors/as-root: root writes into a directory that is read-only for others" \
    "ran skiprule" \
    "ran skiprule/other"
  # The next four catch a lab-case rule wider than its names: by id (of both tests), by reason and by test.
  skip_case other-id 1 "SKIPPED $glue/ptv-054: $lab"
  skip_case reference-other-id 1 "SKIPPED TestGoldenVectors/pair-table-validate/ptv-054: $lab"
  skip_case other-reason 1 "SKIPPED $glue/ptv-050: the fixture is gone"
  skip_case other-test 1 "SKIPPED TestOther/pair-table-validate/ptv-050: $lab"
  # And a judge that lets an unknown skip through, from a helper or from a test file.
  skip_case unlisted-helper 1 "SKIPPED TestOther: the library changed"
  skip_case unlisted-test-file 1 "SKIPPED TestOther: the library changed"
  # catches parents left out of the judge: go test reports a parent as skipped only when it called Skip
  # itself, whatever its subtests did.
  skip_case parent-own 1 \
    "SKIPPED (lab case) $glue/ptv-050: $lab" \
    "SKIPPED TestGoldenVectorsThroughTheGlue: the library changed"
  # These two catch a reason kept by test name alone: the same name in a later package must neither
  # lend its reason to an earlier skip nor inherit one.
  skip_case same-name 1 "SKIPPED TestOther: the library changed"
  skip_case silent-skip 1 "SKIPPED TestOther: "
  # catches a SKIP marker looked for at the start of a line only, which drops the skip altogether.
  skip_case glued 1 "SKIPPED TestOther: the library changed"
  # catches a ran_lines that takes go test's "ok" as proof of a run: -list makes go test print the
  # names, run nothing and still say ok, for both packages.
  got=0
  (
    cd "$mod"
    export SKIP_CASE="" GOWORK=off GOFLAGS=-list=.
    CONFORMANCE_RUN=""
    step_test ./...
  ) >"$out/skip-rule.listing.log" 2>&1 || got=1
  if [ "$got" = 1 ] &&
    grep -q -x -F -e "conformance: go test says ok for skiprule and no test passed there" "$out/skip-rule.listing.log" &&
    grep -q -x -F -e "conformance: go test says ok for skiprule/other and no test passed there" "$out/skip-rule.listing.log" &&
    ! grep -q '^conformance: ran ' "$out/skip-rule.listing.log"; then
    echo "skip-rule: ok nothing-ran"
  else
    echo "skip-rule: FAILED nothing-ran (status $got, wanted 1), the end of its log:" >&2
    tail -n 4 "$out/skip-rule.listing.log" >&2
    wrong="$wrong nothing-ran"
  fi
  # catches a passed_lines that loses a kind of line (the accepted skips of the listed case, the two
  # forms of the importers step) or repeats what a test logged.
  {
    echo "conformance: importers: skiprule/a"
    echo "conformance: the other steps name every package that imports a library"
    echo "conformance: built with go go1.0"
    echo "    skip_test.go:1: conformance: SKIPPED not ours"
    cat "$out/skip-rule.listed.log"
  } >"$out/skip-rule.passed.in"
  got=$(passed_lines "$out/skip-rule.passed.in" | grep -c .) || true
  if [ "$got" != 13 ]; then
    echo "skip-rule: FAILED passed-lines (got $got lines, wanted 13)" >&2
    wrong="$wrong passed-lines"
  else
    echo "skip-rule: ok passed-lines"
  fi
  # catches a narrowed run whose last line reads as a verdict, by any of the three ways to narrow one.
  # Each case sets all three, so that the run this self-test is part of does not decide its result.
  # verdict_case <name> <CONFORMANCE_RUN> <--only> <GOFLAGS> <wanted start of the line>
  verdict_case() {
    got=$(
      CONFORMANCE_RUN=$2
      only=$3
      export GOFLAGS="$4"
      verdict 0
    ) || true
    case "$got" in
      "conformance: $5"*) echo "skip-rule: ok verdict-$1" ;;
      *)
        echo "skip-rule: FAILED verdict-$1 (got: $got)" >&2
        wrong="$wrong verdict-$1"
        ;;
    esac
  }
  # -count=1 is a flag that narrows nothing, so that the case does not depend on a go env file.
  verdict_case whole "" "" -count=1 PASS
  # catches an allowlist that loses a harmless flag or takes the whole value for one word.
  verdict_case harmless "" "" "-mod=readonly -trimpath -p=4 -count=1" PASS
  verdict_case run-variable TestOther "" -count=1 "NARROWED by CONFORMANCE_RUN,"
  verdict_case only "" build -count=1 "NARROWED by --only,"
  verdict_case goflags "" "" -skip=TestOther "NARROWED by GOFLAGS,"
  # These catch a check that knows -run and -skip by their short spellings only.
  verdict_case list "" "" -list=. "NARROWED by GOFLAGS,"
  verdict_case test-run "" "" -test.run=TestOther "NARROWED by GOFLAGS,"
  # catches a lab build read as the release one; the harmless word first catches a check of one word.
  verdict_case tags "" "" "-count=1 -tags=ctrlz_lab" "NARROWED by GOFLAGS,"
  [ -z "$wrong" ] || { echo "skip-rule: failed cases:$wrong" >&2; return 1; }
}

# Exit status 77 is "skipped", the convention of automake test drivers.
step_unbound() {
  if ! command -v unbound >/dev/null 2>&1 && [ ! -x /usr/sbin/unbound ]; then
    echo "SKIP: no unbound binary on this machine" >&2
    return 77
  fi
  if ! command -v nft >/dev/null 2>&1 && [ ! -x /usr/sbin/nft ]; then
    echo "SKIP: no nft binary, which the host filter test of the lab needs" >&2
    return 77
  fi
  if [ "$(id -u)" != 0 ] && ! sudo -n true 2>/dev/null; then
    echo "SKIP: neither root nor passwordless sudo, which the lab address on lo needs" >&2
    return 77
  fi
  if [ ! -d /run/systemd/system ]; then
    echo "SKIP: no running systemd, which the restart test of the lab needs" >&2
    return 77
  fi
  log="$out/unbound-lab.$$"
  rc=0
  sh "$here/scripts/unbound-lab.sh" >"$log" 2>&1 || rc=$?
  cat "$log"
  ran_lines "$log" || rc=1
  rm -f "$log"
  return "$rc"
}

step_vuln() {
  [ -x "$bin" ] || { echo "no built binary: the build step did not run" >&2; return 1; }
  if [ ! -x "$gobin/govulncheck" ] && [ ! -x "$gobin/govulncheck.exe" ]; then
    echo "govulncheck is not installed in $gobin" >&2
    return 1
  fi
  PATH="$gobin:$PATH" govulncheck -mode=binary "$bin"
}

# The licence scan reads the modules the binary was built from (go version -m, so it is the binary's own
# list and not go.mod's) and classifies each module's licence file by its text. Allowed: Apache-2.0, MIT,
# BSD 2 and 3 clause, ISC, Unlicense (AdGuard's libraries and dnsstamps). A module with no licence file, or one the scan cannot place, fails by name
# and is a reviewed addition, never a silent pass. Our own modules (shared) are not third party.
step_licences() {
  [ -x "$bin" ] || { echo "no built binary: the build step did not run" >&2; return 1; }
  mods=$(go version -m "$bin" | awk -F'\t' '$2 == "dep" { print $3 " " $4 }')
  [ -n "$mods" ] || { echo "the binary lists no module, so the scan cannot judge it" >&2; return 1; }
  : >"$out/licence-bad"
  echo "$mods" | while read -r path ver; do
    case "$path" in github.com/Kup1ng/*) continue ;; esac
    dir=$(go list -m -f '{{.Dir}}' "$path@$ver" 2>/dev/null || true)
    if [ -z "$dir" ] || [ ! -d "$dir" ]; then
      echo "licences: $path $ver is not in the module cache" >&2
      echo "$path" >>"$out/licence-bad"
      continue
    fi
    file=$(ls "$dir" | grep -i -E '^(LICEN[CS]E|COPYING|UNLICENSE)([.-].*)?$' | head -n 1 || true)
    if [ -z "$file" ]; then
      echo "licences: $path $ver has no licence file" >&2
      echo "$path" >>"$out/licence-bad"
      continue
    fi
    txt=$(cat "$dir/$file")
    kind=""
    case "$txt" in
      *"Apache License"*"Version 2.0"*) kind=Apache-2.0 ;;
      *"Permission is hereby granted, free of charge"*) kind=MIT ;;
      *"Redistribution and use in source and binary forms"*) kind=BSD ;;
      *"free and unencumbered software released into the public domain"*) kind=Unlicense ;;
      *"Permission to use, copy, modify, and/or distribute"* | *"Permission to use, copy, modify, and distribute"*) kind=ISC ;;
    esac
    if [ -z "$kind" ]; then
      echo "licences: $path $ver: the licence in $file is not one the scan knows" >&2
      echo "$path" >>"$out/licence-bad"
    else
      echo "licences: $path $ver $kind"
    fi
  done
  if [ -s "$out/licence-bad" ]; then
    echo "licences: not allowed or not placed:" >&2
    sort -u "$out/licence-bad" >&2
    return 1
  fi
  return 0
}

mode=run
only=""
while [ $# -gt 0 ]; do
  case "$1" in
    --list) mode=list ;;
    --only) shift; only=${1:?--only needs a comma-separated list of step names} ;;
    *) echo "conformance: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done

wanted() {
  [ -z "$only" ] && return 0
  case ",$only," in *",$1,"*) return 0 ;; esac
  return 1
}

if [ "$mode" = list ]; then
  echo "$steps" | while IFS='|' read -r name desc cmd; do
    printf '%-11s %s\n            runs: %s\n' "$name" "$desc" "$cmd"
  done
  echo "$skipped" | while IFS='|' read -r name desc why; do
    printf '%-11s SKIPPED %s (%s)\n' "$name" "$desc" "$why"
  done
  exit 0
fi
if [ -n "$only" ]; then
  for o in $(echo "$only" | tr ',' ' '); do
    echo "$steps" | cut -d'|' -f1 | grep -qx "$o" || { echo "conformance: no step named $o" >&2; exit 2; }
  done
fi

: >"$out/results"
echo "$steps" | while IFS='|' read -r name desc cmd; do
  wanted "$name" || continue
  # The binary steps need the build even when only they are asked for.
  case "$name" in
    vuln | licences) [ -x "$bin" ] || step_build >"$out/build.log" 2>&1 || true ;;
  esac
  echo "== $name: $desc"
  rc=0
  # No step may read the loop's stdin, which is the rest of the step list: sudo with use_pty reads it
  # to relay it, and the steps after that one would be dropped without a word, the verdict still PASS.
  $cmd </dev/null >"$out/$name.log" 2>&1 || rc=$?
  if [ "$rc" = 0 ]; then
    # To the job log and not to results, which holds one verdict a step.
    passed_lines "$out/$name.log"
    echo "PASS $name" | tee -a "$out/results"
  elif [ "$rc" = 77 ]; then
    tail -n 3 "$out/$name.log"
    echo "SKIPPED $name" | tee -a "$out/results"
  else
    tail -n 40 "$out/$name.log"
    echo "FAIL $name (full log $out/$name.log)" | tee -a "$out/results"
  fi
done
# The lab parts are listed only on a full run, so --only never claims them.
if [ -z "$only" ]; then
  echo "$skipped" | while IFS='|' read -r name desc why; do
    echo "SKIPPED $name: $desc, $why" | tee -a "$out/results"
  done
fi

pass=$(grep -c '^PASS' "$out/results" || true)
fail=$(grep -c '^FAIL' "$out/results" || true)
skip=$(grep -c '^SKIPPED' "$out/results" || true)
echo "conformance: $pass passed, $fail failed, $skip skipped (logs in $out)"
if [ "$fail" != 0 ] || [ "$pass" = 0 ]; then
  echo "conformance: FAIL"
  exit 1
fi
verdict "$skip"
