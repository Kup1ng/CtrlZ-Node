//go:build linux && ctrlz_xraylab

package proxylab

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// The unix sockets of 2.1 on a real node: who the file modes let as far as a connect, and who gets
// an answer behind that. Both layers are tried on their own, because each was made to hold without
// the other: the mode keeps a foreign account out, SO_PEERCRED closes on an account the mode has to
// let in, or one that got into the group.

type socketSpec struct {
	Path string `json:"path"`
	// Speak is what the child says, the same as the socket's real peer would.
	Speak string `json:"speak"`
}

type socketReport struct {
	Who childInfo `json:"who"`
	// Outcome is "eacces", "closed" (let in, then closed with no byte), "answered", "silent" or the
	// error.
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

// runSocket is the child that connects to one socket as whoever it is.
func runSocket() error {
	var s socketSpec
	if err := json.Unmarshal([]byte(os.Getenv(envSpec)), &s); err != nil {
		return err
	}
	rep := socketReport{Who: whoAmI()}
	rep.Outcome, rep.Detail = trySocket(s)
	return json.NewEncoder(os.Stdout).Encode(rep)
}

func socketOutcome(err error) string {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return "eacces"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return "closed"
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "silent"
	}
	return err.Error()
}

// counted says how many bytes came, so that a frame that does not read is never taken for a
// connection closed with nothing.
type counted struct {
	net.Conn
	n int
}

func (c *counted) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.n += n
	return n, err
}

func trySocket(s socketSpec) (outcome, detail string) {
	raw, err := net.DialTimeout("unix", s.Path, 3*time.Second)
	if err != nil {
		return socketOutcome(err), ""
	}
	defer raw.Close()
	c := &counted{Conn: raw}
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	detail, err = speak(c, s.Speak)
	switch {
	case c.n > 0:
		return "answered", detail
	case err != nil:
		return socketOutcome(err), ""
	}
	return "silent", ""
}

func speak(c net.Conn, how string) (string, error) {
	switch how {
	case "listen": // agent.sock: the server speaks first.
		var b [1]byte
		_, err := c.Read(b[:])
		return "bytes", err
	case "link": // proxy.sock: hello and an empty open list get the config.
		if err := sock.LinkCodec.Write(c, &sock.LinkMsg{Type: sock.TLinkHello, Hello: &sock.LinkHello{Run: 1}}); err != nil {
			return "", err
		}
		if err := sock.LinkCodec.Write(c, &sock.LinkMsg{Type: sock.TLinkOpen, Open: &sock.LinkOpen{Last: true}}); err != nil {
			return "", err
		}
		m, err := sock.LinkCodec.Read(c)
		if err != nil {
			return "", err
		}
		return m.Type, nil
	case "serve", "serve_page": // serve.sock: the frame, then a page load. serve_page names a page block does not hold.
		f := &sock.ServeFrame{Name: "shop.blocked.lab", Port: 80, Endpoint: id16(0xe0, 1), Account: id16(0xac, 1),
			Source: []byte{11, 91, 0, 1}, Down: true}
		if how == "serve_page" {
			f.Down, f.PageHash = false, []byte("a page that nobody has stored...")
		}
		if err := sock.ServeCodec.Write(c, f); err != nil {
			return "", err
		}
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: shop.blocked.lab\r\n\r\n"); err != nil {
			return "", err
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		return strings.TrimSpace(line), err
	case "keys": // the block agent socket: after the epoch, block asks for what it lacks.
		if err := sock.BlockCodec.Write(c, &sock.BlockMsg{Type: sock.BlockEpoch, Epoch: &sock.EpochMsg{Epoch: []byte(blockEpoch)}}); err != nil {
			return "", err
		}
		m, err := sock.BlockCodec.Read(c)
		if err != nil {
			return "", err
		}
		return m.Type, nil
	case "ctl": // ctl.sock: one test of a config.
		if err := sock.CtlCodec.Write(c, &sock.CtlMsg{Type: sock.CtlTypeRun, Run: &sock.CtlRun{ID: 1, Version: xrayVersion,
			Op: sock.OpTest, Stdin: []byte(`{"outbounds":[{"protocol":"freedom"}]}`)}}); err != nil {
			return "", err
		}
		m, err := sock.CtlCodec.Read(c)
		if err != nil {
			return "", err
		}
		return m.Type, nil
	case "h2": // api.sock: gRPC, so the HTTP/2 preface and an empty SETTINGS; the server sends its own.
		if _, err := io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"); err != nil {
			return "", err
		}
		var h [9]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return "", err
		}
		if h[3] != 4 {
			return "frame", nil
		}
		return "settings", nil
	}
	return "", errors.New("no such way to speak")
}

type socketCase struct {
	name, path, speak string
	// modeLets are the accounts of accounts.conf that the modes of the path let as far as a
	// connect: written down here, so that a changed group or mode in the package turns this red.
	modeLets []string
	group    string // the group that a foreign account is put into for the second try
	peer     string // the account that gets an answer, for the control
	answer   string
}

func socketCases(slot string) []socketCase {
	return []socketCase{
		{name: "agent", path: "/run/ctrlz/agent.sock", speak: "listen", modeLets: []string{"ctrlz-agent", "ctrlz-dns"},
			group: "ctrlz", peer: "ctrlz-dns", answer: "bytes"},
		{name: "proxy", path: "/run/ctrlz-link/proxy.sock", speak: "link", modeLets: []string{"ctrlz-dns", "ctrlz-proxy"},
			group: "ctrlz-link", peer: "ctrlz-proxy", answer: sock.TLinkConfig},
		{name: "serve", path: "/run/ctrlz-block/serve.sock", speak: "serve", modeLets: []string{"ctrlz-block", "ctrlz-dns", "ctrlz-proxy"},
			group: "ctrlz-link", peer: "ctrlz-proxy", answer: "HTTP/1.1 503 Service Unavailable"},
		{name: "ctl", path: "/run/ctrlz-xrayctl/ctl.sock", speak: "ctl", modeLets: []string{"ctrlz-agent", "ctrlz-xray"},
			group: "ctrlz-xrayctl", peer: "ctrlz-agent", answer: sock.CtlTypeResult},
		// Mode 0600 in a 0700 directory: the group opens nothing, so the mode is the whole rule.
		{name: "api", path: "/run/ctrlz-xray-" + slot + "/api.sock", speak: "h2", modeLets: []string{"ctrlz-xray"},
			group: "ctrlz-xray", peer: "ctrlz-xray", answer: "settings"},
		// Last: its control stops the agent and starts it again.
		{name: "blockagent", path: "/run/ctrlz-block/agent.sock", speak: "keys", modeLets: []string{"ctrlz-agent", "ctrlz-block"},
			group: "ctrlz-blockkey", peer: "ctrlz-agent", answer: sock.BlockNeedPage},
	}
}

// foreignAccounts are every account of the package and one that is none of them. Root is left out:
// it passes every mode, and where it is a peer it is meant to.
var foreignAccounts = []string{"ctrlz-agent", "ctrlz-dns", "ctrlz-proxy", "ctrlz-unbound", "ctrlz-unbound-free",
	"ctrlz-block", "ctrlz-xray", "nobody"}

// Mutations this catches: the peer check of any of the sockets removed (a foreign account in the
// group reads an answer), a socket or its directory given a wider mode or another group (the
// expected eacces becomes closed), and a socket that answers nobody (the control).
func TestUidsSockets(t *testing.T) {
	r := newReport(t, uidsPart, "sockets")
	s := uidsSetup(t)
	s.uidsNode(t)
	slot := activeSlot()
	// A second proxy.sock client would take the real proxy's place, and it would take it back.
	mustSystemctl(t, "stop", unitProxy)

	refused, closed := 0, 0
	cases := socketCases(slot)
	for _, sc := range cases {
		if fi, err := os.Stat(sc.path); err != nil || fi.Mode()&fs.ModeSocket == 0 {
			t.Fatalf("%s is not a socket on this node: %v", sc.path, err)
		}
		_, gid := lookupIDs(t, "ctrlz-agent", sc.group)
		for _, account := range foreignAccounts {
			if account == sc.peer {
				continue
			}
			want := "eacces"
			if slices.Contains(sc.modeLets, account) {
				want = "closed"
			}
			got := runAs[socketReport](t, account, "socket", socketSpec{sc.path, sc.speak})
			r.check(got.Outcome == want, "%s: %s as it is got %q (%s), want %s: the mode of %s or its peer check",
				sc.name, account, got.Outcome, got.Detail, want, sc.path)
			if got.Outcome == "eacces" {
				refused++
			}
			// The same account with the socket's group: what closes now is SO_PEERCRED alone.
			want = "closed"
			if sc.name == "api" {
				want = "eacces" // no group opens it
			}
			got = runAs[socketReport](t, account, "socket", socketSpec{sc.path, sc.speak}, uint32(gid))
			r.check(got.Outcome == want, "%s: %s in the group %s got %q (%s), want %s: the peer check",
				sc.name, account, sc.group, got.Outcome, got.Detail, want)
			if got.Outcome == "closed" {
				closed++
			}
		}
	}
	r.add("sockets", len(cases))
	r.add("eacces_as_is", refused)
	r.add("closed_in_group", closed)

	// The controls: the peer of each socket, saying the same, gets an answer. Without them a socket
	// that nothing serves would refuse everybody and pass.
	answered := 0
	for _, sc := range cases {
		var got socketReport
		if sc.name == "blockagent" {
			got = blockPeer(t, sc)
		} else {
			got = runAs[socketReport](t, sc.peer, "socket", socketSpec{sc.path, sc.speak})
		}
		ok := got.Outcome == "answered" && got.Detail == sc.answer
		r.check(ok, "%s: the peer %s got %q (%s), want the answer %q: the control", sc.name, sc.peer, got.Outcome, got.Detail, sc.answer)
		if ok {
			answered++
		}
	}
	r.add("peers_answered", answered)
	r.done()
}

// blockPeer is the control of the block agent socket. block says nothing on a connect, so the peer
// holds the connection while a page load as ctrlz-proxy makes block ask for a page. The agent is
// stopped, or it would take the one agent connection back.
func blockPeer(t *testing.T, sc socketCase) socketReport {
	t.Helper()
	mustSystemctl(t, "stop", unitAgent)
	peer, serve := asAccount(t, sc.peer, "socket"), asAccount(t, "ctrlz-proxy", "socket")
	type answer struct {
		rep socketReport
		err error
	}
	held := make(chan answer, 1)
	go func() {
		rep, err := childAnswer[socketReport](peer, socketSpec{sc.path, sc.speak})
		held <- answer{rep, err}
	}()
	time.Sleep(time.Second)
	// Its own answer is not judged: with no agent to give the page it may wait past its deadline.
	if _, err := childAnswer[socketReport](serve, socketSpec{"/run/ctrlz-block/serve.sock", "serve_page"}); err != nil {
		t.Error(err)
	}
	a := <-held
	if a.err != nil {
		t.Fatal(a.err)
	}
	mustSystemctl(t, "start", unitAgent)
	return a.rep
}
