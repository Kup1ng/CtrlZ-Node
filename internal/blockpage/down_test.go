package blockpage

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// Every request of a down connection is answered 503 with Retry-After (p4b-proxy 6.5 item 7):
// our page for a page load, nothing for a script or an image and nothing for the unblock path,
// which has nothing to unblock. The agent is never asked for a tenant's page. It fails when a
// down frame is served as a block page, or the unblock path reaches the form.
func TestADownFrameIsAnsweredWithTheTemporaryPage(t *testing.T) {
	h := newHarness(t)
	f := frame("site.example.com", 80, nil)
	f.Down = true
	req := func(method, path, dest string) (*http.Response, string) {
		t.Helper()
		head := method + " " + path + " HTTP/1.1\r\nHost: site.example.com\r\nAccept-Language: en\r\n"
		if dest != "" {
			head += "Sec-Fetch-Dest: " + dest + "\r\n"
		}
		if method == http.MethodPost {
			head += "Content-Length: 0\r\n"
		}
		r, body := h.plain(f, head+"\r\n")
		if r.StatusCode != http.StatusServiceUnavailable || r.Header.Get("Retry-After") != "30" || r.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s (%q): status %d headers %v", method, path, dest, r.StatusCode, r.Header)
		}
		return r, string(body)
	}
	for _, dest := range []string{"document", ""} {
		_, body := req(http.MethodGet, "/", dest)
		if !strings.Contains(body, "This site is temporarily unavailable") || !strings.Contains(body, "Address<code>site.example.com</code>") {
			t.Fatalf("not the down page: %s", body)
		}
		if strings.Contains(body, "<form") || strings.Contains(body, "Blocked address") || strings.Contains(body, "This address is blocked") {
			t.Fatalf("the page reads as a block: %s", body)
		}
	}
	// A form a visitor was sending to the site is a page load too.
	if _, body := req(http.MethodPost, "/login", "document"); !strings.Contains(body, "temporarily unavailable") {
		t.Fatalf("a posted page load: %q", body)
	}
	for _, c := range []struct{ method, path, dest string }{
		{http.MethodGet, "/app.js", "script"},
		{http.MethodGet, "/logo.png", "image"},
		{http.MethodPost, unblockPath, "document"},
		{http.MethodPost, unblockPath, ""},
	} {
		if r, body := req(c.method, c.path, c.dest); body != "" || r.Header.Get("Content-Type") != "" {
			t.Fatalf("%s %s (%q): %q", c.method, c.path, c.dest, body)
		}
	}
	// HEAD: the headers of the page, no body. (h.plain reads every answer as a GET's.)
	r, _ := h.plain(f, "GET / HTTP/1.1\r\nHost: site.example.com\r\n\r\n")
	srv, cli := net.Pipe()
	go h.s.ServeConn(srv)
	defer cli.Close()
	_ = cli.SetDeadline(time.Now().Add(10 * time.Second))
	if err := sock.ServeCodec.Write(cli, f); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.WriteString(cli, "HEAD / HTTP/1.1\r\nHost: site.example.com\r\n\r\n") }()
	br := bufio.NewReader(cli)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodHead})
	if err != nil {
		t.Fatal(err)
	}
	if rest, _ := io.ReadAll(br); resp.StatusCode != http.StatusServiceUnavailable || len(rest) != 0 ||
		resp.ContentLength != r.ContentLength || r.ContentLength <= 0 {
		t.Fatalf("HEAD: %d, %d bytes, Content-Length %d and %d", resp.StatusCode, len(rest), resp.ContentLength, r.ContentLength)
	}
	if n := h.pageAsks.Load(); n != 0 {
		t.Fatalf("a down page asked the agent for %d pages", n)
	}
}

// A down page asks for its account's key as any handshake does, marked soft. The pause between
// two asks of an account does not let it swallow the ask of a Branded page, which is the one the
// agent counts (6.5 item 9).
func TestASoftKeyAskDoesNotSwallowACountedOne(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	var sent []bool
	k := newKeyring(func(_, _ []byte, soft bool) bool {
		sent = append(sent, soft)
		return true
	}, nil, func() time.Time { return now })
	k.setEpoch([]byte("EPOCH001"))
	ask := func(soft bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		_, _ = k.get(ctx, ids(1), ids(2), soft)
	}
	ask(true)
	ask(true)  // paced
	ask(false) // counts: goes out inside the pause of the soft one
	ask(false) // paced
	ask(true)  // paced: the counted one covers it
	if len(sent) != 2 || !sent[0] || sent[1] {
		t.Fatalf("need_key frames (soft flags): %v", sent)
	}
	now = now.Add(AskEvery)
	ask(true)
	if len(sent) != 3 || !sent[2] {
		t.Fatalf("after the pause: %v", sent)
	}
}

// An account with no root is never answered. The first connection of a pause waits KeyWait, so
// that an account with a root gets its page, and a later soft need does not wait again: it
// would hold a place under the node's shared caps only to be closed in the handshake. A
// counted need still waits. It fails when the soft need waits for an old ask, when it gives up
// on a fresh one, or when a counted need gives up too.
func TestASoftNeedDoesNotWaitForAnOldAsk(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	k := newKeyring(func(_, _ []byte, _ bool) bool { return true }, nil, func() time.Time { return now })
	k.setEpoch([]byte("EPOCH001"))
	// waits says get held on to the end of d, which is below KeyWait.
	waits := func(soft bool, d time.Duration) bool {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()
		if _, err := k.get(ctx, ids(1), ids(2), soft); !errors.Is(err, ErrNoKey) {
			t.Fatalf("get: %v", err)
		}
		return ctx.Err() != nil
	}
	const short, long = 20 * time.Millisecond, KeyWait / 2
	if !waits(true, short) {
		t.Fatal("the first need of a pause did not wait")
	}
	now = now.Add(KeyWait / 2)
	if !waits(true, short) {
		t.Fatal("an answer may still be coming: the need did not wait")
	}
	now = now.Add(KeyWait / 2)
	if waits(true, long) {
		t.Fatal("a soft need waited for an ask that had KeyWait to be answered")
	}
	if !waits(false, short) {
		t.Fatal("a counted need did not wait for its own ask")
	}
	now = now.Add(KeyWait)
	if !waits(false, short) {
		t.Fatal("a counted need inside its pause did not wait")
	}
	now = now.Add(AskEvery)
	if !waits(true, short) {
		t.Fatal("the first need of the next pause did not wait")
	}
}
