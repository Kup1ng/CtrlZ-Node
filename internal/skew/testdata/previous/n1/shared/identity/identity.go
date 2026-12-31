package identity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/Kup1ng/CtrlZ-Shared/names"
)

const (
	ResolverIDLen = 26
	DoHTokenLen   = 32
	VerifyLen     = names.VerifyLen
	ClientMax     = names.ClientMax
	ProofLen      = 10
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func isB32(c byte) bool { return c >= 'a' && c <= 'z' || c >= '2' && c <= '7' }

func allB32(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isB32(s[i]) {
			return false
		}
	}
	return true
}

func ValidResolverID(s string) bool { return allB32(s, ResolverIDLen) }

func ValidDoHToken(s string) bool { return allB32(s, DoHTokenLen) }

func ValidVerifyLabel(s string) bool { return names.ValidVerifyLabel(s) }

func ValidClient(s string) bool { return names.ValidClientLabel(s) }

func randomB32(nChars int) (string, error) {

	buf := make([]byte, (nChars*5+7)/8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return strings.ToLower(b32.EncodeToString(buf))[:nChars], nil
}

func NewResolverID() (string, error) { return randomB32(ResolverIDLen) }

func NewDoHToken() (string, error) { return randomB32(DoHTokenLen) }

func NewVerifyLabel() (string, error) { return randomB32(VerifyLen) }

func SlugClient(alias string) (string, bool) {
	s := norm.NFKC.String(alias)
	var b strings.Builder
	dash := false
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			r += 'a' - 'A'
			fallthrough
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
		default:
			dash = true
		}
	}
	out := b.String()
	if len(out) > ClientMax {
		out = out[:ClientMax]
	}
	out = strings.Trim(out, "-")
	if out == "" {
		return "", false
	}
	return out, true
}

func RIDHash(rid string) [16]byte {
	h := sha256.Sum256([]byte("ctrlz-rid-v1\x00" + rid))
	var out [16]byte
	copy(out[:], h[:16])
	return out
}

func AccountHash(tenantID []byte) []byte {
	if len(tenantID) != 16 {
		return nil
	}
	h := sha256.Sum256(append([]byte("ctrlz-account-v1\x00"), tenantID...))
	return append([]byte(nil), h[:16]...)
}

func TokenHash(token string) [32]byte {
	return sha256.Sum256([]byte("ctrlz-doh-v1\x00" + token))
}

func ClientHash(label string) [16]byte {
	h := sha256.Sum256([]byte("ctrlz-client-v1\x00" + label))
	var out [16]byte
	copy(out[:], h[:16])
	return out
}

func ProofCode(proofKey []byte, label string, src netip.Addr) string {
	m := hmac.New(sha256.New, proofKey)
	m.Write([]byte("ctrlz-proof-v1\x00" + label + "\x00" + src.Unmap().String()))
	return strings.ToLower(b32.EncodeToString(m.Sum(nil)))[:ProofLen]
}

var ErrBadPath = errors.New("identity: unrecognized path")

func TokenMatches(token string, want [32]byte) bool {
	got := TokenHash(token)
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}
