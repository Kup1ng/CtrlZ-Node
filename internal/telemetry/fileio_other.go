//go:build !linux

package telemetry

import (
	"fmt"
	"os"
	"path/filepath"
)

// writeSpoolFile is the portable form of the Linux writer, for development hosts: a hidden
// temporary name that is renamed. The node runs on Linux only.
func writeSpoolFile(dir, name string, data []byte) error { return writeViaRename(dir, name, data) }

func writeViaRename(dir, name string, data []byte) error {
	tmp := filepath.Join(dir, "."+name+".tmp")
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		_ = os.Remove(tmp) // see fileio_linux.go: a cut-short write leaves a hidden file
		return fmt.Errorf("telemetry: write spool file: %w", err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("telemetry: name spool file: %w", err)
	}
	return nil
}

// diskFree reports plenty on a host that is not the node, so tests run there.
func diskFree(string) (free, total uint64, err error) { return 1 << 50, 1 << 51, nil }
