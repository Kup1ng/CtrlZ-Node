package proxylab

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The script judges the lab by its own list of cases, and go runs only what the list names. This
// test holds the two together in the ordinary job: a case written and not listed would run
// nowhere, and its part would still be green.
//
// Mutations it catches: a test of a part left out of the script's list; a listed test that is
// gone or renamed; a case listed under a name that its test does not report.
func TestTheScriptListsEveryCase(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "proxy-lab.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// Each part's files start with its name, so a new file of a part is read without a change here.
	for part, prefix := range map[string]string{"load": "load", "attacks": "attack", "faults": "fault", "uids": "uids"} {
		list := regexp.MustCompile(`(?m)^` + part + `\)\n\s*cases="([^"]*)"`).FindSubmatch(script)
		if list == nil {
			t.Fatalf("the script has no list for the part %s", part)
		}
		var listed, names []string
		for _, c := range strings.Fields(string(list[1])) {
			test, name, ok := strings.Cut(c, ":")
			if !ok {
				t.Fatalf("%q of the part %s names no case", c, part)
			}
			listed, names = append(listed, test), append(names, name)
		}
		files, err := filepath.Glob(prefix + "*_test.go")
		if err != nil {
			t.Fatal(err)
		}
		var written []string
		var source strings.Builder
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			source.Write(b)
			for _, m := range regexp.MustCompile(`(?m)^func (Test\w+)\(`).FindAllSubmatch(b, -1) {
				written = append(written, string(m[1]))
			}
		}
		slices.Sort(written)
		slices.Sort(listed)
		// One test may carry two cases, each with its own line and name.
		listed = slices.Compact(listed)
		if len(written) == 0 || !slices.Equal(written, listed) {
			t.Errorf("part %s: the tests written are %v, the script runs %v", part, written, listed)
		}
		for _, name := range names {
			if !strings.Contains(source.String(), `"`+name+`"`) {
				t.Errorf("part %s: no test reports the case %q", part, name)
			}
		}
	}
}
