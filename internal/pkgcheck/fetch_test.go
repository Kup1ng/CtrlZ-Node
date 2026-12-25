package pkgcheck

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fetchFunctions cuts FETCH_PACE, FETCH_TRIES, curl_once and fetch out of the real
// node.sh, so the test runs the shipped text and not a copy of it.
func fetchFunctions(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(realPackaging, "install", "node.sh"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	start, end := -1, -1
	for i, l := range lines {
		if start < 0 && strings.HasPrefix(l, "FETCH_PACE=") {
			start = i
		}
		if start >= 0 && l == "fetch() {" {
			for j := i; j < len(lines); j++ {
				if lines[j] == "}" {
					end = j
					break
				}
			}
			break
		}
	}
	if start < 0 || end < 0 {
		t.Fatal("node.sh: FETCH_PACE .. fetch() not found")
	}
	return strings.Join(lines[start:end+1], "\n")
}

// runFetch runs fetch with a stub curl that answers with the exit codes in rcs, one per
// call, repeating the last one, and returns how many times curl ran and whether fetch
// ended the script (die) or returned.
func runFetch(t *testing.T, rcs []int) (calls int, died bool) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on this machine")
	}
	dir := t.TempDir()
	count := filepath.Join(dir, "count")
	var codes []string
	for _, r := range rcs {
		codes = append(codes, strconv.Itoa(r))
	}
	// The stub counts its calls and picks the exit code by call number. sleep is a stub
	// too: the test is about the number of attempts, not the pauses.
	stub := "#!/bin/sh\nn=$(cat \"" + filepath.ToSlash(count) + "\" 2>/dev/null || echo 0)\nn=$((n+1))\necho $n >\"" + filepath.ToSlash(count) + "\"\n" +
		"set -- " + strings.Join(codes, " ") + "\ni=1\nfor c; do [ \"$i\" -eq \"$n\" ] && exit \"$c\"; i=$((i+1)); last=$c; done\nexit \"$last\"\n"
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sleep"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := "PIN=x; TOK=/nonexistent; HUB_ADDR=hub.invalid\ndie() { echo \"die: $*\" >&2; exit 3; }\n" +
		fetchFunctions(t) + "\nFETCH_PACE=0\nfetch /install/x \"" + filepath.ToSlash(filepath.Join(dir, "out")) + "\" 100\n"
	// A fetch that never gives up (the bound removed) must fail the test, not hang it.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, sh, "-c", script)
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = append(os.Environ(), "PATH="+filepath.ToSlash(dir)+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	b, _ := os.ReadFile(count)
	calls, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	if ctx.Err() != nil {
		return calls, false // timed out: the caller sees a wrong count
	}
	if ee, ok := err.(*exec.ExitError); ok {
		died = ee.ExitCode() == 3
		if !died {
			t.Fatalf("fetch script failed unexpectedly: %v: %s", err, out)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	return calls, died
}

// The retry is bounded, repeats exactly the cut-connection codes and never a real
// answer (a pin mismatch above all). pkgcheck sees the text; this runs it.
func TestFetchRetryBoundAndNeverRetriesAnAnswer(t *testing.T) {
	for _, rc := range []int{7, 18, 35, 52, 55, 56} {
		calls, died := runFetch(t, []int{rc})
		if calls != 8 || !died {
			t.Errorf("curl exit %d forever: %d calls, died=%v; want 8 calls and die", rc, calls, died)
			break
		}
	}
	for _, rc := range []int{90, 60, 22, 63, 28} {
		calls, died := runFetch(t, []int{rc})
		if calls != 1 || !died {
			t.Errorf("curl exit %d: %d calls, died=%v; want 1 call and die", rc, calls, died)
		}
	}
	if calls, died := runFetch(t, []int{56, 35, 0}); calls != 3 || died {
		t.Errorf("two cuts then success: %d calls, died=%v; want 3 calls and success", calls, died)
	}
}
