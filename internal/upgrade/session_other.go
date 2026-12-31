//go:build !unix

package upgrade

import "os/exec"

// ownSession mirrors session_unix.go; the node runs on Linux only and this keeps the package
// building on a development host.
func ownSession(*exec.Cmd) {}
