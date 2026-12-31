package proxy

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Throwaway: which sockets of this machine take a classic filter, and what the process may do.
func TestDiagFilter(t *testing.T) {
	var u unix.Utsname
	_ = unix.Uname(&u)
	t.Logf("DIAG kernel %s uid %d", unix.ByteSliceToString(u.Release[:]), os.Getuid())
	b, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "Cap") || strings.HasPrefix(l, "Seccomp") || strings.HasPrefix(l, "NoNewPrivs") {
			t.Log("DIAG", l)
		}
	}
	for _, f := range []string{"/proc/sys/net/core/bpf_jit_limit", "/proc/sys/net/core/bpf_jit_enable", "/proc/sys/net/core/bpf_jit_harden", "/proc/sys/kernel/unprivileged_bpf_disabled", "/proc/sys/net/core/optmem_max", "/sys/kernel/security/lsm", "/sys/kernel/security/lockdown"} {
		v, err := os.ReadFile(f)
		t.Log("DIAG", f, strings.TrimSpace(string(v)), err)
	}
	pass := []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: 1 << 20}}
	attach := func(fd int) error {
		return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: 1, Filter: &pass[0]})
	}
	for _, p := range []struct {
		n       string
		typ, pr int
	}{{"udp", unix.SOCK_DGRAM, 0}, {"tcp", unix.SOCK_STREAM, 0}, {"mptcp", unix.SOCK_STREAM, 262}} {
		fd, err := unix.Socket(unix.AF_INET, p.typ, p.pr)
		if err != nil {
			t.Log("DIAG socket", p.n, err)
			continue
		}
		lock, lerr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_LOCK_FILTER)
		t.Log("DIAG", p.n, "fresh: attach:", attach(fd), "locked:", lock, lerr)
		_ = unix.Close(fd)
	}
	for _, mp := range []bool{false, true} {
		lc := net.ListenConfig{}
		lc.SetMultipathTCP(mp)
		ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		near, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		for n, x := range map[string]net.Conn{"accepted": near, "dialled": c} {
			tcpFD(x, func(fd int) {
				lock, lerr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_LOCK_FILTER)
				pr, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL)
				t.Log("DIAG listener mptcp", mp, n, "protocol", pr, "attach:", attach(fd), "locked:", lock, lerr)
			})
		}
		_ = c.Close()
		_ = near.Close()
		_ = ln.Close()
	}
	t.Error("DIAG end")
}
