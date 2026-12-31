//go:build linux

package proxy

// The target ends first on the kernel's own sockets (p4b-proxy 5.5, lane PROXYANSWER): a unix
// socket as serve.sock, whose close with bytes unread fails the proxy's writes and, behind the
// answer, its reads; and Sys.Gone as TCP_INFO gives it.

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// A block process that answers a large upload and closes, as ctrlz-block does with a head over
// 16 KiB or a method it refuses: every client has the whole answer and then its end. Which of the
// two sides of the proxy meets the close first is the kernel's, so it is asked many times.
// Mutations: the connection killed on a write error toward the target, or on the reset that
// follows the answer; no drain before the close.
func TestAnAnswerSurvivesACloseWithTheUploadUnread(t *testing.T) {
	path := filepath.Join(t.TempDir(), "serve.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				readHead(c)
				_, _ = c.Write([]byte(refuse))
				_ = c.Close()
			}()
		}
	}()
	r := newRig(t, func(o *Options) {
		o.Sys = NewSys()
		o.DialServe = func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		}
	})
	r.handshake(testConfig())
	body := make([]byte, 1<<20)
	for i := range 40 {
		c := post(t, r, blockVerdict)
		written := make(chan struct{})
		go func() {
			defer close(written)
			_, _ = c.Write(body)
		}()
		got, err := io.ReadAll(c)
		if err != nil || string(got) != refuse {
			t.Fatalf("request %d: got %d bytes, %v; want the answer and its end", i, len(got), err)
		}
		<-written
		_ = c.Close()
		waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
	}
}

// Mutations: a half close of either side read as gone (a target's write error then ends the
// client with its answer unsent); a reset not read as gone.
func TestGoneIsASocketTheKernelClosed(t *testing.T) {
	pair := func() (a, b *net.TCPConn) {
		ln := listenTCP(t)
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
		_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		return s.(*net.TCPConn), c.(*net.TCPConn)
	}
	sys := NewSys()
	open := func(what string, c net.Conn) {
		t.Helper()
		if sys.Gone(c) {
			t.Fatalf("%s reads as gone", what)
		}
	}

	a, b := pair()
	open("an open socket", a)
	_ = b.CloseWrite()
	if _, err := a.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read %v", err)
	}
	open("a socket whose peer half closed", a)

	a, b = pair()
	_ = a.CloseWrite()
	if _, err := b.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read %v", err)
	}
	open("a socket this side half closed", a)

	a, b = pair()
	_ = b.SetLinger(0)
	_ = b.Close()
	if _, err := a.Read(make([]byte, 1)); err == nil || err == io.EOF {
		t.Fatalf("read %v, want the reset", err)
	}
	if !sys.Gone(a) {
		t.Fatal("a socket that was reset does not read as gone")
	}
}
