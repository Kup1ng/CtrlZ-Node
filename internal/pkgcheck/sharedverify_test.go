package pkgcheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// SC 8a.10: shared-verify fails when zone-failover.json is stale. The tool
// that judges the file has its own tests in shared/cmd/sharedtool; what can
// silently go is the wrapper calling it and passing its exit status on. So the
// real wrappers run here with a stand-in go that records each call and fails
// the one the case names.
//
// Mutations this catches: the failover-vectors line removed; `exec` left on
// the verify line, which ends the script before the check; `|| true` after the
// check; in the PowerShell form, either exit status dropped.
func TestSharedVerifyRunsTheVectorFreshnessCheck(t *testing.T) {
	root := filepath.Join("..", "..")
	shells := []struct {
		name, script string
		argv         []string
	}{
		{"sh", "shared-verify.sh", []string{"sh"}},
		{"powershell", "shared-verify.ps1", []string{"pwsh", "-NoProfile", "-NonInteractive", "-File"}},
	}
	// Windows PowerShell has another name and, unlike pwsh, needs the policy
	// switch to run an unsigned script.
	if _, err := exec.LookPath("pwsh"); err != nil {
		shells[1].argv = []string{"powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"}
	}

	// Arguments of a call: -C <dir> run ./cmd/sharedtool <command> ..., so the
	// command is the fifth. Both forms of the stand-in are written because
	// PowerShell on Windows does not run a file without an extension.
	stubs := map[string]string{
		"go":     "#!/bin/sh\necho \"$5\" >>\"$STUB_LOG\"\n[ \"$5\" = \"$STUB_FAIL\" ] && exit 1\nexit 0\n",
		"go.cmd": "@echo off\r\n>>\"%STUB_LOG%\" echo %5\r\nif \"%5\"==\"%STUB_FAIL%\" exit /b 1\r\nexit /b 0\r\n",
	}

	for _, sh := range shells {
		// Not a skip: an unexpected skip fails a CI shard, and the text check at
		// the end still reads the script where its shell is not installed.
		if _, err := exec.LookPath(sh.argv[0]); err != nil {
			t.Logf("%s is not run: no %s here", sh.script, sh.argv[0])
			continue
		}
		for _, side := range []bool{false, true} {
			for _, fail := range []string{"none", "verify", "failover-vectors"} {
				name := sh.name + "/one copy/fail " + fail
				if side {
					name = sh.name + "/both copies/fail " + fail
				}
				t.Run(name, func(t *testing.T) {
					dir := t.TempDir()
					body, err := os.ReadFile(filepath.Join(root, "scripts", sh.script))
					if err != nil {
						t.Fatal(err)
					}
					script := filepath.Join(dir, "Ctrl Z Node", "scripts", sh.script)
					bin := filepath.Join(dir, "bin")
					mk := []string{filepath.Dir(script), bin, filepath.Join(dir, "Ctrl Z Node", "shared")}
					if side {
						mk = append(mk, filepath.Join(dir, "Ctrl Z Panel", "shared"))
					}
					for _, d := range mk {
						if err := os.MkdirAll(d, 0o755); err != nil {
							t.Fatal(err)
						}
					}
					if err := os.WriteFile(script, body, 0o755); err != nil {
						t.Fatal(err)
					}
					for n, s := range stubs {
						if err := os.WriteFile(filepath.Join(bin, n), []byte(s), 0o755); err != nil {
							t.Fatal(err)
						}
					}
					log := filepath.Join(dir, "calls")
					cmd := exec.Command(sh.argv[0], append(sh.argv[1:len(sh.argv):len(sh.argv)], script)...)
					cmd.Env = append(os.Environ(),
						"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
						"STUB_LOG="+filepath.ToSlash(log), "STUB_FAIL="+fail)
					out, err := cmd.CombinedOutput()
					if (err != nil) != (fail != "none") {
						t.Fatalf("exit %v with %q failing\n%s", err, fail, out)
					}
					calls, err := os.ReadFile(log)
					if err != nil {
						t.Fatalf("the stand-in go was never called: %v\n%s", err, out)
					}
					want := "verify failover-vectors"
					if fail == "verify" {
						want = "verify"
					}
					if got := strings.Join(strings.Fields(string(calls)), " "); got != want {
						t.Errorf("calls %q, want %q\n%s", got, want, out)
					}
				})
			}
		}
	}

	// The stand-in cannot see the path the check is given.
	for _, sh := range shells {
		body, err := os.ReadFile(filepath.Join(root, "scripts", sh.script))
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(body), `\`, "/")
		if !strings.Contains(text, "failover-vectors --check") || !strings.Contains(text, "shared/vectors/zone-failover.json") {
			t.Errorf("%s does not check shared/vectors/zone-failover.json", sh.script)
		}
	}
}
