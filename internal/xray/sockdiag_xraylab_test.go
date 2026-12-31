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
	cli, s := stalledUpload(t)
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
}
