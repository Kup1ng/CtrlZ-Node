//go:build !unix

package upgrade

import "os"

// The node runs on Linux only; this keeps the package building on a development host.
func openRegular(src *os.Root, rel string) (*os.File, error) { return src.Open(rel) }

// flushPath is a no-op on a development host, as syncDir is.
func flushPath(string) error { return nil }

// syncDir is a no-op on a development host: the node runs on Linux only.
func syncDir(string) error { return nil }
