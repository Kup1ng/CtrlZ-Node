//go:build !unix

package verify

import "os"

// The node runs on Linux only; this keeps the package building on a development host.
func openChainFile(src *os.Root, name string) (*os.File, error) { return src.Open(name) }
