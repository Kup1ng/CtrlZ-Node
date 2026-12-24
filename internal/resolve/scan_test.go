package resolve

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// N6 (p4-nodes.md 11.2), second half: an upstream client is built by
// resolve.NewUpstream and nowhere else. dnsproxy's upstream package is imported
// by exactly one non-test file of the module, upstream.go, so no other code can
// build a client with a missing bootstrap address or a zero timeout, and none can
// take dnsproxy's own DoH client back in (Plan.md D66).
func TestOnlyNewUpstreamBuildsClients(t *testing.T) {
	var offenders []string
	for _, root := range []string{"..", "../../cmd"} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if strings.Contains(string(b), "dnsproxy/upstream") && filepath.Base(p) != "upstream.go" {
				offenders = append(offenders, filepath.ToSlash(p))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(offenders) != 0 {
		t.Fatalf("dnsproxy upstream imported outside resolve/upstream.go: %v", offenders)
	}
	b, err := os.ReadFile("upstream.go")
	if err != nil {
		t.Fatal(err)
	}
	// The udp, DoH and DoT kinds never reach dnsproxy: they return before the
	// options are built.
	s := string(b)
	j := strings.Index(s, "upstream.AddressToUpstream(")
	for _, branch := range []string{"UPSTREAM_KIND_UDP {\n\t\t// Our own client", "UPSTREAM_KIND_DOH {\n\t\t// D66", "UPSTREAM_KIND_DOT {\n\t\t// T-551"} {
		if i := strings.Index(s, branch); i < 0 || j < 0 || i > j {
			t.Fatal("the udp, DoH and DoT branches of NewUpstream must come before the dnsproxy constructor")
		}
	}
}

// N14 (p4-nodes 11.2): no code here hands a message of the network to the
// library's parser; readReply does it, after the reply has been priced. The
// library's client reads replies with that parser too.
func TestUpstreamClientsNeverUnpackThemselves(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	call := regexp.MustCompile(`\.(Unpack|ReadMsg)\(|\bdns\.(Client\b|Exchange\w*\()`)
	read := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		read++
		if m := call.Find(src); m != nil {
			t.Errorf("%s calls %s: every upstream reply goes through readReply", name, m)
		}
	}
	if read < 9 {
		t.Fatalf("only %d files read", read)
	}
}
