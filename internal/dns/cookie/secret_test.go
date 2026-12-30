package cookie

import (
	"bytes"
	"encoding/base64"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
)

// canaryKey is a secret whose bytes cannot show up in output by accident.
func canaryKey() (secretKey, []byte) {
	b := new([32]byte)
	for i := range b {
		b[i] = byte(0xc7 + i)
	}
	return secretKey{bytes: func() *[32]byte { return b }}, b[:]
}

var verbs = []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t", "%o", "%b", "%c", "%U", "%e", "%p", "%10s", "%-30v"}

// needles is every way the first bytes of the key could be written: whatever fmt
// makes of them under each verb, and the forms of the encoders.
func needles(key []byte) []string {
	head := [4]byte(key[:4])
	out := []string{
		"199 200 201", "199,200,201", "c7c8c9", "c7 c8 c9", "0xc7, 0xc8",
		base64.StdEncoding.EncodeToString(key[:6]),
		string(key[:4]),
	}
	for _, v := range verbs {
		s := strings.Trim(fmt.Sprintf(v, head), "[]{}")
		// An address or an error marker is not the key; a form of fewer than
		// eight characters could show up in an address by chance.
		if len(s) >= 8 && !strings.HasPrefix(s, "0x") && !strings.HasPrefix(s, "%!") {
			out = append(out, s)
		}
	}
	return out
}

func assertNoKey(t *testing.T, sink, got string, key []byte) {
	t.Helper()
	low := strings.ToLower(got)
	for _, n := range needles(key) {
		if strings.Contains(got, n) || strings.Contains(low, strings.ToLower(n)) {
			t.Errorf("%s leaked the cookie secret: %q", sink, got)
			return
		}
	}
}

// secretSinks is every shape a key, or a Jar that holds one, can reach a
// formatter or a logger in. The unexported fields are the point: fmt calls no
// method on them.
func secretSinks(t *testing.T) (map[string]any, []byte) {
	t.Helper()
	j, err := New()
	if err != nil {
		t.Fatal(err)
	}
	k, raw := canaryKey()
	j.cur, j.prev, j.have = k, k, true
	return map[string]any{
		"key":       k,
		"key ptr":   &k,
		"jar":       j,
		"unexp key": struct{ k secretKey }{k},
		"exp key":   struct{ K secretKey }{k},
		"unexp jar": struct{ j *Jar }{j},
		"exp jar":   struct{ J *Jar }{j},
		"slice":     []secretKey{k},
		"map":       map[string]secretKey{"k": k},
		"deep":      struct{ in struct{ k secretKey } }{struct{ k secretKey }{k}},
	}, raw
}

// A cookie secret reaches no format verb. Mutation caught: the key is held as a
// [32]byte, or as a pointer to one (%s of a struct follows it).
func TestSecretIsNotFormatted(t *testing.T) {
	sinks, raw := secretSinks(t)
	for _, v := range verbs {
		for name, x := range sinks {
			assertNoKey(t, v+" of "+name, fmt.Sprintf(v, x), raw)
		}
	}
	for name, x := range sinks {
		assertNoKey(t, "Println of "+name, fmt.Sprintln(x), raw)
		assertNoKey(t, "Errorf of "+name, fmt.Errorf("cookie: %v", x).Error(), raw)
	}
}

// A cookie secret reaches no log and no encoder. Mutation caught: the same, or an
// exported field that carries the bytes.
func TestSecretIsNotLoggedOrEncoded(t *testing.T) {
	sinks, raw := secretSinks(t)
	var out bytes.Buffer
	for _, h := range []slog.Handler{slog.NewTextHandler(&out, nil), slog.NewJSONHandler(&out, nil)} {
		l := slog.New(h)
		for name, x := range sinks {
			out.Reset()
			l.Error("cookie "+name, "value", x, slog.Any("again", x), slog.Group("g", "value", x))
			if out.Len() == 0 {
				t.Fatalf("%s: nothing was logged, so nothing was measured", name)
			}
			assertNoKey(t, "slog of "+name, out.String(), raw)
		}
	}
	for name, x := range sinks {
		if b, err := json.Marshal(x); err == nil {
			assertNoKey(t, "json of "+name, string(b), raw)
		}
		var g bytes.Buffer
		if err := gob.NewEncoder(&g).Encode(x); err == nil {
			assertNoKey(t, "gob of "+name, g.String(), raw)
		}
	}
}

// A key that is printed, logged or encoded directly says that it was withheld,
// so a line that would have held it is easy to find. Mutation caught: secretKey
// loses Format, GoString, String, LogValue, MarshalText or MarshalBinary.
func TestSecretSaysRedacted(t *testing.T) {
	k, _ := canaryKey()
	for _, v := range verbs {
		if v == "%p" || v == "%T" {
			continue // fmt answers these itself, with no method of the value
		}
		if got := fmt.Sprintf(v, k); got != redacted {
			t.Errorf("%s of a key is %q", v, got)
		}
	}
	if k.String() != redacted || k.GoString() != redacted || k.LogValue().String() != redacted {
		t.Error("a method of the key does not answer with the marker")
	}
	if b, err := json.Marshal(k); err != nil || string(b) != `"`+redacted+`"` {
		t.Errorf("json: %q %v", b, err)
	}
	if b, err := k.MarshalBinary(); err != nil || string(b) != redacted {
		t.Errorf("binary: %q %v", b, err)
	}
}

// Mutation caught: NewWithSecret does not use the secret it is given, so that a
// test which searches a node's files for it searches for nothing.
func TestNewWithSecretUsesTheSecretGiven(t *testing.T) {
	secret := [32]byte{1, 2, 3}
	a, b, other := NewWithSecret(secret), NewWithSecret(secret), NewWithSecret([32]byte{4})
	client, src := []byte("01234567"), netip.MustParseAddr("192.0.2.1")
	server := a.Make(client, src)
	if !b.Verify(client, server, src) || other.Verify(client, server, src) {
		t.Fatal("a jar does not make its cookies with the secret it was given")
	}
}
