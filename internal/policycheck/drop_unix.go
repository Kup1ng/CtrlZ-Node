//go:build unix

package policycheck

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// agentUser is the account check-policy becomes (packaging/accounts.conf).
const agentUser = "ctrlz-agent"

// dropTo gives up root for the agent's account, after it has seen that dir is that account's
// own directory. A process that is not root stays as it is.
//
// The account is fixed by name and never read off the path: the agent owns the parent of dir,
// so it can put a link there to a directory of any account, and root would become that account
// to parse files the agent wrote.
func dropTo(dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	u, err := user.Lookup(agentUser)
	if err != nil {
		return fmt.Errorf("the account of the agent: %w", err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid == 0 {
		return errors.New("the account of the agent is not an unprivileged one")
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("the image directory: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() || int(st.Uid) != uid {
		return errors.New("the image directory is not a directory of the agent's account")
	}
	// The group of the directory (ctrlz), under which the blobs are written too.
	gid := int(st.Gid)
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return fmt.Errorf("leaving root: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("leaving root: %w", err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("leaving root: %w", err)
	}
	return nil
}
