package field

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// F-r2-1: a directory as --out is refused before the run, not at the final rename.
func TestPreflightRefusesDirectory(t *testing.T) {
	c := newFake(t).config()
	if err := c.Preflight(t.TempDir()); err == nil {
		t.Fatal("a directory was accepted as --out")
	}
}

// F-r2-1: when the rename fails the data is kept and its place is in the error.
func TestWriteFileKeepsDataOnFailedRename(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "out")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	err := WriteFile(target, []byte("{}"))
	if err == nil || !strings.Contains(err.Error(), "kept in") {
		t.Fatalf("%v", err)
	}
	m, _ := filepath.Glob(filepath.Join(dir, ".ctrlz-field-*"))
	if len(m) != 1 {
		t.Fatalf("temp files: %v", m)
	}
}

// F-r2-2: a DoT or DoQ client resolves its own host name, not the DoH one.
func TestReconnectLooksUpTheHostOfItsProtocol(t *testing.T) {
	c := newFake(t).config()
	c.DoHName, c.DoTName, c.DoQName = "a.example.org", "b.example.org", "c.example.org"
	var asked []string
	c.Lookup = func(_ context.Context, n string) ([]netip.Addr, error) {
		asked = append(asked, n)
		return nil, nil
	}
	for _, p := range []Proto{DoH, DoT, DoQ} {
		c.reconnectTick(context.Background(), &Querier{c}, p)
	}
	if strings.Join(asked, ",") != "a.example.org,b.example.org,c.example.org" {
		t.Fatalf("looked up: %v", asked)
	}
}

// F-r2-3: a PROXY_IP that was dark before the drop proves nothing about the drop.
func TestProxyBlockNotDarkBeforeIsNotAPass(t *testing.T) {
	f := newFake(t)
	f.proxyClose()
	c := f.config()
	c.BlockedName = "blocked.example.com"
	c.MarkWait = 20 * time.Millisecond
	rep := c.RunProxyBlock(context.Background(), newMarker(c))
	if rep.ProxyDark {
		t.Fatalf("%+v", rep)
	}
	if len(rep.Notes) != 1 || !strings.Contains(rep.Notes[0], "before the drop") {
		t.Fatalf("notes: %v", rep.Notes)
	}
}

// F-r2-4: the 26-character id of a client name is a secret whatever the slug is.
func TestSecretsHoldTheIdOfAnyClientSuffix(t *testing.T) {
	c := newFake(t).config()
	rid := "abcdefghijklmnopqrstuvwxyz"
	c.DoHName = rid + "-laptop.dns.example.org"
	found := false
	for _, s := range c.Secrets() {
		if s == rid {
			found = true
		}
	}
	if !found {
		t.Fatal("the bare id is not a secret")
	}
}
