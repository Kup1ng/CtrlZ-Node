package proxy

import (
	"bytes"
	"context"
	"flag"
	"math"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Throwaway: what a filter on a TCP socket of this kernel sees and what is held behind the hole.
func diagFilter(kind int) []unix.SockFilter {
	hdr := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 12},
		{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: 0xf0},
		{Code: unix.BPF_ALU | unix.BPF_RSH | unix.BPF_K, K: 2},
		{Code: unix.BPF_MISC | unix.BPF_TAX},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_LEN},
	}
	pass := unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: math.MaxUint32}
	drop := unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K}
	switch kind {
	case 0: // pass all
		return []unix.SockFilter{pass}
	case 1: // pass all with a small number
		return []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: 1 << 20}}
	case 2: // the first byte of data
		return append(hdr,
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JGT | unix.BPF_X, Jf: 3},
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_IND},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 'H', Jf: 1},
			drop, pass)
	case 3: // one byte of data: by length
		return append(hdr,
			unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_SUB | unix.BPF_X},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 1, Jf: 1},
			drop, pass)
	case 4: // reads the first byte of data and passes whatever it is
		return append(hdr,
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JGT | unix.BPF_X, Jf: 1},
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_IND},
			pass)
	}
	return nil
}

func TestDiagHelper(t *testing.T) {
	if flag.NArg() != 3 {
		return
	}
	n := make([]int, 3)
	for i := range n {
		n[i], _ = strconv.Atoi(flag.Arg(i))
	}
	p, err := unix.PidfdOpen(n[0], 0)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.PidfdGetfd(p, n[1], 0)
	if err != nil {
		t.Fatal(err)
	}
	f := diagFilter(n[2])
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}); err != nil {
		t.Fatal(err)
	}
}

func TestDiagHole(t *testing.T) {
	s := NewSys()
	info := func(c net.Conn) (ti *unix.TCPInfo, inq int, mem [9]uint32) {
		tcpFD(c, func(fd int) {
			ti, _ = unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
			inq, _ = unix.IoctlGetInt(fd, unix.SIOCINQ)
		})
		return
	}
	for _, mp := range []bool{true, false} {
		for kind := range 5 {
			lc := net.ListenConfig{}
			lc.SetMultipathTCP(mp)
			ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			client, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			near, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			self, _ := os.Executable()
			var out []byte
			tcpFD(near, func(fd int) {
				out, err = exec.Command("sudo", "-n", self, "-test.run=^TestDiagHelper$", "--", strconv.Itoa(os.Getpid()), strconv.Itoa(fd), strconv.Itoa(kind)).CombinedOutput()
			})
			t.Logf("DIAG mptcp %v filter %d attach: %v %s", mp, kind, err, bytes.TrimSpace(out))
			_ = client.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
			n1, e1 := client.Write([]byte{'H'})
			sent := 0
			var e2 error
			for i := 0; i < 16 && e2 == nil; i++ {
				var n int
				n, e2 = client.Write(bytes.Repeat([]byte{'x'}, 8<<10))
				sent += n
			}
			for _, d := range []time.Duration{0, 20 * time.Millisecond, 300 * time.Millisecond, time.Second} {
				time.Sleep(d)
				ti, inq, _ := info(near)
				ci, _, _ := info(client)
				h, ok := s.Held(near)
				q, _ := s.Held(client)
				t.Logf("DIAG   +%v wrote %d/%v %d/%v held %d/%v inq %d ooo %d rcvd %d segs_in %d rcvspace %d | client held %d unacked %d sacked %d lost %d retrans %d cwnd %d mss %d notsent %d", d, n1, e1, sent, e2, h, ok, inq,
					ti.Rcv_ooopack, ti.Bytes_received, ti.Segs_in, ti.Rcv_space, q, ci.Unacked, ci.Sacked, ci.Lost, ci.Total_retrans, ci.Snd_cwnd, ci.Snd_mss, ci.Notsent_bytes)
			}
			_ = client.Close()
			_ = near.Close()
			_ = ln.Close()
		}
	}
	t.Error("DIAG end")
}
