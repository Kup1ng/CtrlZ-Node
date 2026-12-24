package proxy

// Encrypted Client Hello (T-055-verdict-B-3): the name proxy can read is the outer one, and it is
// judged like any other name. The inner name is not seen, so a Grant of it opens nothing: the
// client gets a refused connection and no address of the outer name's server is dialled for it.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

const (
	echOuter = "public.example.com"
	echInner = "hidden.example.com"
)

// echHello is the ClientHello a real client of echInner sends when the server publishes an ECH
// configuration whose public name is echOuter.
func echHello(t *testing.T) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey().Bytes()
	u16 := func(b []byte, n int) []byte { return binary.BigEndian.AppendUint16(b, uint16(n)) }
	contents := []byte{1}            // config_id
	contents = u16(contents, 0x0020) // DHKEM(X25519, HKDF-SHA256)
	contents = append(u16(contents, len(pub)), pub...)
	contents = u16(u16(u16(contents, 4), 0x0001), 0x0001) // HKDF-SHA256, AES-128-GCM
	contents = append(contents, 0, byte(len(echOuter)))   // maximum_name_length, public_name
	contents = u16(append(contents, echOuter...), 0)      // no extensions
	config := append(u16(u16(nil, 0xfe0d), len(contents)), contents...)
	list := append(u16(nil, len(config)), config...)

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		_ = tls.Client(a, &tls.Config{ServerName: echInner, MinVersion: tls.VersionTLS13,
			EncryptedClientHelloConfigList: list, InsecureSkipVerify: true}).Handshake()
	}()
	buf := make([]byte, 16<<10)
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	hello := buf[:n]
	if !bytes.Contains(hello, []byte(echOuter)) || bytes.Contains(hello, []byte(echInner)) {
		t.Fatal("the client did not send an outer hello, so this test proves nothing")
	}
	return hello
}

// onlyFor is a dns that has a Grant for one name.
func onlyFor(name, socks string) func(*sock.LinkLookup) *sock.LinkVerdict {
	want := []byte{}
	for _, l := range bytes.Split([]byte(name), []byte(".")) {
		want = append(append(want, byte(len(l))), l...)
	}
	want = append(want, 0)
	return func(l *sock.LinkLookup) *sock.LinkVerdict {
		if !bytes.Equal(l.Name, want) {
			return &sock.LinkVerdict{ID: l.ID, Kind: sock.VerdictNone}
		}
		return proxyVerdict(socks)(l.ID)
	}
}

// Mutations: a hello with the ECH extension let through before the lookup (the first case), or
// refused before it (the second).
func TestAnEncryptedClientHelloIsJudgedByItsOuterName(t *testing.T) {
	hello := echHello(t)
	t.Run("a Grant for the inner name alone", func(t *testing.T) {
		r := loopRig(t, 2000)
		exit := newSocks(t, answerThenEcho)
		r.answerAll(onlyFor(echInner, exit.addr()))
		expectClosed(t, sendTo(t, r.addr(1), hello))
		if n := len(exit.requests()); n != 0 {
			t.Fatalf("%d dials for a connection with no Grant of the name it shows", n)
		}
	})
	t.Run("a Grant for the outer name", func(t *testing.T) {
		r := loopRig(t, 2000)
		exit := newSocks(t, answerThenEcho)
		r.answerAll(onlyFor(echOuter, exit.addr()))
		c := sendTo(t, r.addr(1), hello)
		got := make([]byte, len("hello"))
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
}
