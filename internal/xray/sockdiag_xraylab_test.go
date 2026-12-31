//go:build linux && ctrlz_xraylab

package xray

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The request ends exactly that socket. It needs CAP_NET_ADMIN, which the runner of the ordinary suite
// does not have, and a skip there fails that suite: so it is built for the Xray lab alone, whose job has
// to run it under sudo.
func TestTheKernelEndsAStalledUpload(t *testing.T) {
	cli, _, s := stalledUpload(t)
	n, err := endTCP(context.Background(), []diagSock{s})
	if errors.Is(err, unix.EPERM) {
		t.Skip("SOCK_DESTROY needs CAP_NET_ADMIN")
	}
	if err != nil || n != 1 {
		t.Fatalf("ended %d, %v", n, err)
	}
	_ = cli.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, werr := cli.Write([]byte("x"))
	var ne net.Error
	if werr == nil || (errors.As(werr, &ne) && ne.Timeout()) {
		t.Fatalf("the writer goes on after its socket was ended: %v", werr)
	}
	// Asked again, the socket is gone, which is no refusal.
	if n, err := endTCP(context.Background(), []diagSock{s}); n != 0 || err != nil {
		t.Fatalf("a second end: %d, %v", n, err)
	}
	t.Run("closed with its data", func(t *testing.T) { endsAClosedUpload(t) })
}

// A closed socket that still holds data, as Xray leaves one, is ended too and holds it no more.
func endsAClosedUpload(t *testing.T) {
	cli, _, s := stalledUpload(t)
	gone := closedWithData(t, cli, s)
	n, err := endTCP(context.Background(), []diagSock{gone})
	if err != nil || n != 1 {
		t.Fatalf("ended %d, %v", n, err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var all []diagSock
		if err := dumpTCP(context.Background(), afInet, func(b []byte) error {
			var e error
			all, e = parseDiag(b, all)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		held := uint64(0)
		for _, got := range all {
			if got.id == gone.id {
				held = got.mem
			}
		}
		// A kernel that leaves an ended orphan to its timers shows it still, with nothing in it.
		if held < gone.mem/4 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("still holds %d of %d bytes", held, gone.mem)
		}
	}
}
