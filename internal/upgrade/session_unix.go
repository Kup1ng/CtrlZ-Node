//go:build unix

package upgrade

import (
	"os/exec"
	"syscall"
)

// ownSession starts c as the leader of a new session.
func ownSession(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
