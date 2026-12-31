package skew

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// seed derives a key of the record from a label. These keys exist only in this test: they are
// derived from a sentence in this public file, so they are no secret of any server, and the record
// does not have to hold a private key at all.
func seed(label string) []byte {
	h := sha256.Sum256([]byte("ctrlz skew record, a test key and not a secret: " + label))
	return h[:]
}

// NodeKey is the key of the recorded node.
func NodeKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.ParseRawPrivateKey(elliptic.P256(), seed("node identity"))
}

// NodeKeyPEM is NodeKey as the enrolment writes keys/node.key. The recorder checks that N-1 wrote
// these very bytes before it leaves the file out of the record.
func NodeKeyPEM() ([]byte, error) {
	k, err := NodeKey()
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// SpoolPublicKey is the analytics key the recorded NodeConfig carries: the node seals its spool to
// it, so a spool file of N-1 is a real one.
func SpoolPublicKey() ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(seed("spool"))
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

// Signer signs as the hub's policy key does, under a root of its own. The same seeds give the same
// root in both releases, so a test of this release can continue the signed log the record holds.
type Signer struct {
	root *signv1.Root
	key  ed25519.PrivateKey
	id   []byte
}

// NewSigner makes the signer of the record.
func NewSigner() *Signer {
	mk := func(label string) (*signv1.PublicKey, ed25519.PrivateKey) {
		priv := ed25519.NewKeyFromSeed(seed(label))
		pub := priv.Public().(ed25519.PublicKey)
		return &signv1.PublicKey{KeyId: manifest.KeyID(pub), Ed25519: pub}, priv
	}
	pol, polKey := mk("policy")
	o1, _ := mk("offline 1")
	o2, _ := mk("offline 2")
	far := int64(1) << 40
	return &Signer{key: polKey, id: pol.KeyId, root: &signv1.Root{Version: 1, ExpiresAt: far,
		Keys: []*signv1.PublicKey{o1, o2, pol}, Threshold: 2, RootKeyIds: [][]byte{o1.KeyId, o2.KeyId},
		Roles: []*signv1.RoleGrant{
			{Role: signv1.Role_ROLE_BUNDLE, KeyIds: [][]byte{o1.KeyId, o2.KeyId}, Threshold: 2, ExpiresAt: far},
			{Role: signv1.Role_ROLE_POLICY, KeyIds: [][]byte{pol.KeyId}, Threshold: 1, ExpiresAt: far},
		}}}
}

// Root is the root of trust that grants the signer.
func (s *Signer) Root() *signv1.Root { return s.root }

// Sign signs a payload of a type.
func (s *Signer) Sign(typ string, payload []byte) *signv1.Envelope {
	return &signv1.Envelope{PayloadType: typ, Payload: payload, Signatures: []*signv1.Signature{
		{KeyId: s.id, Sig: ed25519.Sign(s.key, manifest.SigningInput(typ, payload))},
	}}
}
