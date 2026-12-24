package manifest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

const (
	MaxEnvelope = 4 << 20

	MaxFileSize    = 4 << 30
	MaxBundleFiles = 100_000
	MaxPathLen     = 255

	MaxSignatures = 64

	signContext = "ctrlz-sign-v1\x00"
)

var (
	ErrTooLarge     = errors.New("manifest: envelope too large")
	ErrRootExpired  = errors.New("manifest: root expired")
	ErrNoRole       = errors.New("manifest: role not granted by the root")
	ErrRoleExpired  = errors.New("manifest: role delegation expired")
	ErrThreshold    = errors.New("manifest: not enough valid signatures")
	ErrBadRoot      = errors.New("manifest: malformed root")
	ErrBadPath      = errors.New("manifest: unsafe bundle path")
	ErrNotRegular   = errors.New("manifest: bundle entry is not a regular file")
	ErrNotListed    = errors.New("manifest: file is not listed in the manifest")
	ErrSizeMismatch = errors.New("manifest: file size differs from the manifest")
	ErrBadManifest  = errors.New("manifest: malformed manifest")
	ErrNoExpiry     = errors.New("manifest: root or delegation without an expiry")

	ErrTooManySignatures = errors.New("manifest: more signatures than keys that could sign")
)

func SigningInput(payloadType string, payload []byte) []byte {
	out := make([]byte, 0, len(signContext)+8+len(payloadType)+len(payload))
	out = append(out, signContext...)
	out = binary.BigEndian.AppendUint64(out, uint64(len(payloadType)))
	out = append(out, payloadType...)
	return append(out, payload...)
}

const (
	TypeHead = "ctrlz/head"

	TypePairTable = "ctrlz/pair-table"

	TypeRoot = "ctrlz/root"

	typeManifestPrefix = "ctrlz/manifest/"
)

var (
	ErrPayloadType     = errors.New("manifest: unknown payload type")
	ErrRoleMismatch    = errors.New("manifest: role may not sign this payload type")
	ErrManifestExpired = errors.New("manifest: manifest expired")
	ErrRollback        = errors.New("manifest: version lower than the highest seen")
	ErrBelowMinVersion = errors.New("manifest: rollback target below min_version")
	ErrRootVersion     = errors.New("manifest: new root version is not the old version plus one")
	ErrKindMismatch    = errors.New("manifest: kind differs from the payload type")
	ErrRootNotCoSigned = errors.New("manifest: new root is not signed by its own keys")
	ErrUnsignableRoot  = errors.New("manifest: new root has fewer offline keys than its threshold")
)

func ManifestPayloadType(k signv1.Kind) string {
	return typeManifestPrefix + strings.ToLower(strings.TrimPrefix(k.String(), "KIND_"))
}

func catalogKind(k signv1.Kind) bool {
	switch k {
	case signv1.Kind_KIND_FILTERS, signv1.Kind_KIND_GEOIP, signv1.Kind_KIND_SERVICES, signv1.Kind_KIND_DNSROOT, signv1.Kind_KIND_CERTS:
		return true
	}
	return false
}

func RoleFor(payloadType string) (signv1.Role, bool) {
	switch payloadType {
	case TypeHead, TypePairTable:
		return signv1.Role_ROLE_POLICY, true
	}
	for n := range signv1.Kind_name {
		k := signv1.Kind(n)
		if k == signv1.Kind_KIND_UNSPECIFIED {
			continue
		}
		if payloadType == ManifestPayloadType(k) {
			if catalogKind(k) {
				return signv1.Role_ROLE_CATALOG, true
			}
			return signv1.Role_ROLE_BUNDLE, true
		}
	}
	return signv1.Role_ROLE_UNSPECIFIED, false
}

func KeyID(pub []byte) []byte {
	h := sha256.Sum256(pub)
	return h[:16]
}

func DelegationExpired(root *signv1.Root, role signv1.Role, now int64) bool {
	if root == nil || root.ExpiresAt == 0 || now >= root.ExpiresAt {
		return true
	}
	for _, g := range root.Roles {
		if g.Role == role {
			return g.ExpiresAt == 0 || now >= g.ExpiresAt
		}
	}
	return true
}

func Verify(env *signv1.Envelope, root *signv1.Root, role signv1.Role, wantType string, now int64) ([]byte, error) {
	return verify(env, root, role, wantType, now, ed25519.Verify)
}

type sigCheck func(pub ed25519.PublicKey, msg, sig []byte) bool

func verify(env *signv1.Envelope, root *signv1.Root, role signv1.Role, wantType string, now int64, check sigCheck) ([]byte, error) {
	if env == nil || root == nil {
		return nil, ErrBadRoot
	}
	if len(env.Payload) > MaxEnvelope {
		return nil, ErrTooLarge
	}
	if len(env.Signatures) > MaxSignatures {
		return nil, ErrTooManySignatures
	}
	want, ok := RoleFor(wantType)
	if !ok {
		return nil, ErrPayloadType
	}
	if want != role {
		return nil, ErrRoleMismatch
	}
	if env.PayloadType != wantType {
		return nil, ErrPayloadType
	}
	if root.ExpiresAt == 0 {
		return nil, ErrNoExpiry
	}
	if role != signv1.Role_ROLE_POLICY && now >= root.ExpiresAt {
		return nil, ErrRootExpired
	}
	var grant *signv1.RoleGrant
	for _, g := range root.Roles {
		if g.Role == role {
			grant = g
			break
		}
	}
	if grant == nil || grant.Threshold == 0 {
		return nil, ErrNoRole
	}
	if grant.ExpiresAt == 0 {
		return nil, ErrNoExpiry
	}
	if role != signv1.Role_ROLE_POLICY && now >= grant.ExpiresAt {
		return nil, ErrRoleExpired
	}
	pub, err := keyMap(root)
	if err != nil {
		return nil, err
	}

	if _, err := rootSigners(root, pub); err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	for _, id := range grant.KeyIds {
		if _, ok := pub[string(id)]; !ok {
			return nil, ErrBadRoot
		}
		allowed[string(id)] = true
	}

	if len(env.Signatures) > len(allowed) {
		return nil, ErrTooManySignatures
	}
	if n := countValid(env, pub, allowed, check); n < grant.Threshold {
		return nil, fmt.Errorf("%w: %d of %d", ErrThreshold, n, grant.Threshold)
	}
	return env.Payload, nil
}

func keyMap(root *signv1.Root) (map[string]ed25519.PublicKey, error) {
	pub := map[string]ed25519.PublicKey{}
	seenKey := map[string]bool{}
	for _, k := range root.Keys {
		if len(k.Ed25519) != ed25519.PublicKeySize || !bytes.Equal(k.KeyId, KeyID(k.Ed25519)) {
			return nil, ErrBadRoot
		}

		if _, dup := pub[string(k.KeyId)]; dup || seenKey[string(k.Ed25519)] {
			return nil, ErrBadRoot
		}
		seenKey[string(k.Ed25519)] = true
		pub[string(k.KeyId)] = k.Ed25519
	}
	return pub, nil
}

func countValid(env *signv1.Envelope, pub map[string]ed25519.PublicKey, allowed map[string]bool, check sigCheck) uint32 {
	msg := SigningInput(env.PayloadType, env.Payload)
	tried := map[string]bool{}
	var valid uint32
	for _, s := range env.Signatures {
		id := string(s.KeyId)
		if !allowed[id] || tried[id] || len(s.Sig) != ed25519.SignatureSize {
			continue
		}
		tried[id] = true
		if check(pub[id], msg, s.Sig) {
			valid++
		}
	}
	return valid
}

func rootSigners(root *signv1.Root, pub map[string]ed25519.PublicKey) (map[string]bool, error) {
	signers := make(map[string]bool, len(root.RootKeyIds))
	for _, id := range root.RootKeyIds {
		if _, ok := pub[string(id)]; !ok || signers[string(id)] {
			return nil, ErrBadRoot
		}
		signers[string(id)] = true
	}
	for _, g := range root.Roles {

		seen := make(map[string]bool, len(g.KeyIds))
		for _, id := range g.KeyIds {
			if seen[string(id)] {
				return nil, ErrBadRoot
			}
			seen[string(id)] = true
			switch g.Role {
			case signv1.Role_ROLE_POLICY, signv1.Role_ROLE_CATALOG:
				if signers[string(id)] {
					return nil, ErrBadRoot
				}
			case signv1.Role_ROLE_BUNDLE:
				if !signers[string(id)] {
					return nil, ErrBadRoot
				}
			}
		}
	}
	return signers, nil
}

func VerifyRoot(env *signv1.Envelope, old *signv1.Root) (*signv1.Root, error) {
	return verifyRoot(env, old, ed25519.Verify)
}

func verifyRoot(env *signv1.Envelope, old *signv1.Root, check sigCheck) (*signv1.Root, error) {
	if env == nil || old == nil {
		return nil, ErrBadRoot
	}
	if len(env.Payload) > MaxEnvelope {
		return nil, ErrTooLarge
	}
	if len(env.Signatures) > MaxSignatures {
		return nil, ErrTooManySignatures
	}
	if env.PayloadType != TypeRoot {
		return nil, ErrPayloadType
	}
	oldPub, err := keyMap(old)
	if err != nil {
		return nil, err
	}
	oldSigners, err := rootSigners(old, oldPub)
	if err != nil {
		return nil, err
	}
	if old.Threshold == 0 {
		return nil, ErrBadRoot
	}
	if n := countValid(env, oldPub, oldSigners, check); n < old.Threshold {
		return nil, fmt.Errorf("%w: %d of %d", ErrThreshold, n, old.Threshold)
	}

	next := &signv1.Root{}
	if err := proto.Unmarshal(env.Payload, next); err != nil {
		return nil, ErrBadRoot
	}
	if next.Version != old.Version+1 {
		return nil, ErrRootVersion
	}
	newPub, err := keyMap(next)
	if err != nil {
		return nil, err
	}
	if next.Threshold == 0 {
		return nil, ErrBadRoot
	}
	if next.ExpiresAt == 0 {
		return nil, ErrNoExpiry
	}
	for _, g := range next.Roles {
		if g.Threshold == 0 || int(g.Threshold) > len(g.KeyIds) {
			return nil, ErrBadRoot
		}
		if g.ExpiresAt == 0 {
			return nil, ErrNoExpiry
		}
		for _, id := range g.KeyIds {
			if _, ok := newPub[string(id)]; !ok {
				return nil, ErrBadRoot
			}
		}
	}
	offline, err := rootSigners(next, newPub)
	if err != nil {
		return nil, err
	}
	if uint32(len(offline)) < next.Threshold {
		return nil, ErrUnsignableRoot
	}
	if n := countValid(env, newPub, offline, check); n < next.Threshold {
		return nil, fmt.Errorf("%w: %d of %d", ErrRootNotCoSigned, n, next.Threshold)
	}
	return next, nil
}

func VerifyManifest(env *signv1.Envelope, root *signv1.Root, kind signv1.Kind, now int64) (*signv1.Manifest, error) {
	if env == nil {
		return nil, ErrBadRoot
	}
	wantType := ManifestPayloadType(kind)
	role, ok := RoleFor(wantType)
	if !ok || !strings.HasPrefix(wantType, typeManifestPrefix) {
		return nil, ErrPayloadType
	}
	payload, err := Verify(env, root, role, wantType, now)
	if err != nil {
		return nil, err
	}
	m := &signv1.Manifest{}
	if err := proto.Unmarshal(payload, m); err != nil {
		return nil, ErrBadManifest
	}
	if m.Kind != kind {
		return nil, ErrKindMismatch
	}
	if err := CheckManifest(m); err != nil {
		return nil, err
	}
	return m, nil
}

func CheckManifestFresh(m *signv1.Manifest, now int64, highestSeen uint64) error {
	if m == nil || m.MinVersion > m.Version {
		return ErrBadManifest
	}
	if now <= math.MaxInt64-FutureSlack && (m.CreatedAt > now+FutureSlack || m.Version > VersionNumber(now+FutureSlack)) {
		return ErrFuture
	}
	if m.ExpiresAt != 0 && now >= m.ExpiresAt {
		return ErrManifestExpired
	}
	if m.Version < highestSeen {
		return ErrRollback
	}
	return nil
}

func CheckRollbackTarget(current *signv1.Manifest, target uint64) error {
	if current == nil {
		return ErrBadManifest
	}
	if target < current.MinVersion {
		return ErrBelowMinVersion
	}
	return nil
}

func CheckPath(p string) error {
	if p == "" || len(p) > MaxPathLen {
		return ErrBadPath
	}
	if strings.ContainsAny(p, "\\\x00:") || strings.HasPrefix(p, "/") {
		return ErrBadPath
	}
	for _, el := range strings.Split(p, "/") {
		if el == "" || el == "." || el == ".." {
			return ErrBadPath
		}
		if last := el[len(el)-1]; last == '.' || last == ' ' {
			return ErrBadPath
		}
		if reservedDeviceName(el) {
			return ErrBadPath
		}
	}
	return nil
}

func reservedDeviceName(el string) bool {
	stem := el
	if i := strings.IndexByte(stem, '.'); i >= 0 {
		stem = stem[:i]
	}
	stem = strings.ToLower(strings.TrimRight(stem, " "))
	switch stem {
	case "con", "prn", "aux", "nul":
		return true
	}
	if len(stem) == 4 && (strings.HasPrefix(stem, "com") || strings.HasPrefix(stem, "lpt")) && stem[3] >= '1' && stem[3] <= '9' {
		return true
	}
	return false
}

func CheckManifest(m *signv1.Manifest) error {
	if m == nil || len(m.Files) > MaxBundleFiles {
		return ErrBadManifest
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if err := CheckPath(f.Path); err != nil {
			return err
		}
		if len(f.Sha256) != 32 || f.Size > MaxFileSize {
			return ErrBadManifest
		}
		k := strings.ToLower(f.Path)
		if seen[k] {
			return ErrBadManifest
		}
		seen[k] = true
	}
	return nil
}

type Index struct {
	files map[string]*signv1.FileEntry
}

func NewIndex(m *signv1.Manifest) (*Index, error) {
	if err := CheckManifest(m); err != nil {
		return nil, err
	}
	ix := &Index{files: make(map[string]*signv1.FileEntry, len(m.Files))}
	for _, f := range m.Files {
		ix.files[f.Path] = f
	}
	return ix, nil
}

func (ix *Index) CheckEntry(path string, mode fs.FileMode, size uint64) error {
	if err := CheckPath(path); err != nil {
		return err
	}
	if !mode.IsRegular() {
		return ErrNotRegular
	}
	f, ok := ix.files[path]
	if !ok {
		return ErrNotListed
	}
	if f.Size != size {
		return ErrSizeMismatch
	}
	return nil
}

const FutureSlack = 86_400

func VersionNumber(unix int64) uint64 {
	if unix < 0 {
		unix = 0
	}
	t := time.Unix(unix, 0).UTC()
	return uint64(t.Year())*100_000_000 + uint64(t.Month())*1_000_000 + uint64(t.Day())*10_000 + uint64(t.Hour())*100 + uint64(t.Minute())
}

func CheckNodeFiles(m *signv1.Manifest) error {
	if m == nil {
		return ErrBadManifest
	}

	var allowed []string
	switch m.Kind {
	case signv1.Kind_KIND_DNSROOT:
		allowed = []string{"root.zone"}
	case signv1.Kind_KIND_GEOIP:
		allowed = []string{"country.mmdb", "asn.mmdb"}
	case signv1.Kind_KIND_NODE, signv1.Kind_KIND_XRAY, signv1.Kind_KIND_UNBOUND, signv1.Kind_KIND_OS_DEBS:
		return nil
	default:
		return ErrNodeKind
	}
	if len(m.Files) == 0 {
		return ErrBadManifest
	}
	for _, f := range m.Files {
		ok := false
		for _, a := range allowed {
			ok = ok || f.Path == a
		}
		if !ok {
			return fmt.Errorf("%w: %q is not in the list of %s", ErrNotListed, f.Path, ManifestPayloadType(m.Kind))
		}
	}
	return nil
}
