//go:build linux

package catalog

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

// A mapped file that loses its pages under the reader (a failing disk, here a truncation) is a
// SIGBUS. With panic-on-fault set, as Open sets it, the read is a panic that isFault recognises,
// and not the end of the process.
func TestAFaultOnAMappedFileIsARecoverablePanic(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, make([]byte, 2*os.Getpagesize()), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := mapDescriptor(f, 2*os.Getpagesize())
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	var got any
	func() {
		defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
		defer func() { got = recover() }()
		_ = m.data[os.Getpagesize()+1]
	}()
	if got == nil || !isFault(got) {
		t.Fatalf("the read of a lost page gave %v", got)
	}
}
