//go:build linux

package sock

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"os"
	"syscall"
)

// bootIDFile is new at every boot of the machine.
const bootIDFile = "/proc/sys/kernel/random/boot_id"

// ProcessRun names the process at the other end of c for as long as it lives: the boot of this
// machine and the pid the kernel recorded for the socket (SO_PEERCRED). A restart of the agent
// keeps the name and every restart of that process changes it, so the pair peer learns of a new
// dns process with nothing new for dns to say (p4b-proxy 4.5). The pid alone would repeat after a
// reboot, where the units start in the same order. The hash makes it 16 opaque bytes.
//
// False when either cannot be read: no name is better than one that may repeat.
func ProcessRun(c net.Conn) (run [16]byte, ok bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return run, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return run, false
	}
	var cred *syscall.Ucred
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		cred, gerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || gerr != nil || cred.Pid <= 0 {
		return run, false
	}
	boot, err := os.ReadFile(bootIDFile)
	if err != nil || len(bytes.TrimSpace(boot)) == 0 {
		return run, false
	}
	sum := sha256.Sum256(binary.BigEndian.AppendUint32(bytes.TrimSpace(boot), uint32(cred.Pid)))
	return [16]byte(sum[:16]), true
}
