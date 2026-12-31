//go:build linux

package proxy

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// The probes of an idle client connection are 5 s apart (p4b-proxy 5.4). TCP_USER_TIMEOUT ends
// a connection 60 s after its peer was last heard of, and at Go's 15 s a burst that lost three
// probes or their answers in a row reset a healthy one.
//
// Mutation it catches: the listener with Go's default keepalive, probes 15 s apart.
func TestAnAcceptedConnectionIsProbedEveryFiveSeconds(t *testing.T) {
	ln, err := ProductionOptions().Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var on, idle, interval int
	if !tcpFD(c, func(fd int) {
		on, _ = unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_KEEPALIVE)
		idle, _ = unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_KEEPIDLE)
		interval, _ = unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_KEEPINTVL)
	}) {
		t.Fatal("the accepted socket cannot be read")
	}
	if on != 1 || idle != 15 || interval != 5 {
		t.Fatalf("keepalive %d, idle %d s, interval %d s; want 1, 15, 5", on, idle, interval)
	}
}
