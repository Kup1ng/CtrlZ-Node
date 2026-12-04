package vectors

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"io"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// The P6 groups (p6-ops 11.3). Both build their inputs from a recipe, with the vector keys of
// manifestgroup.go, so the files hold no binary and any harness reproduces the same bytes.

// ---- bundle-archive -------------------------------------------------------------

// ArchiveCase is one case of bundle-archive: a signed bundle file built from the recipe, then
// one named mutation of its bytes, then ReadArchive (and manifest.CheckNodeFiles when
// node_files is set).
type ArchiveCase struct {
	ID         string        `json:"id"`
	Why        string        `json:"why"`
	Kind       string        `json:"kind"`
	Want       string        `json:"want"`
	Version    uint64        `json:"version"`
	CreatedAt  int64         `json:"created_at"`
	ExpiresAt  int64         `json:"expires_at"`
	MinVersion uint64        `json:"min_version"`
	Now        int64         `json:"now"`
	Highest    uint64        `json:"highest"`
	Files      []ArchiveFile `json:"files"`
	Signers    []string      `json:"signers"`
	Mutate     string        `json:"mutate"`
	NodeFiles  bool          `json:"node_files"`
	Expect     WireExpect    `json:"expect"`
}

// ArchiveFile is a file of the recipe: its content is the byte (7i + len(path)) at i, so the size
// is all a case needs to say.
type ArchiveFile struct {
	Path string `json:"path"`
	Size int    `json:"size"`
}

func kindOf(s string) signv1.Kind {
	if v, ok := signv1.Kind_value["KIND_"+strings.ToUpper(s)]; ok {
		return signv1.Kind(v)
	}
	return signv1.Kind_KIND_UNSPECIFIED
}

func archiveContent(f ArchiveFile) []byte {
	b := make([]byte, f.Size)
	for i := range b {
		b[i] = byte(7*i + len(f.Path))
	}
	return b
}

func runBundleArchiveGroup(t *testing.T, g *GroupFile) {
	var cases []ArchiveCase
	if err := decodeStrict(g.Cases, &cases); err != nil {
		t.Fatalf("%s: %v", g.Group, err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			if msg := runArchiveCase(&c); msg != "" {
				t.Errorf("%s: %s\n  case: %s", c.ID, msg, c.Why)
			}
		})
	}
}

// tarEntry is one 512-byte USTAR header and its padded data, written here and not by the
// manifest package so that a bug in the writer cannot hide in the vector that checks the reader.
func tarEntry(name string, typeflag byte, data []byte) []byte {
	var h [512]byte
	copy(h[0:], name)
	copy(h[100:], "0000644\x00")
	copy(h[108:], "0000000\x00")
	copy(h[116:], "0000000\x00")
	copy(h[124:], fmt.Sprintf("%011o\x00", len(data)))
	copy(h[136:], "00000000000\x00")
	h[156] = typeflag
	copy(h[257:], "ustar\x00")
	copy(h[263:], "00")
	tarSum(&h)
	out := append([]byte{}, h[:]...)
	out = append(out, data...)
	return append(out, make([]byte, (512-len(data)%512)%512)...)
}

func tarSum(h *[512]byte) {
	for i := 148; i < 156; i++ {
		h[i] = ' '
	}
	var s int
	for _, c := range h {
		s += int(c)
	}
	copy(h[148:], fmt.Sprintf("%06o\x00 ", s))
}

type tarSpan struct{ off, end int } // a whole entry: header and padded data

// tarSpans walks a well-formed archive of this runner's making.
func tarSpans(raw []byte) []tarSpan {
	var out []tarSpan
	for off := 0; off+512 <= len(raw); {
		if bytes.Equal(raw[off:off+512], make([]byte, 512)) {
			break
		}
		var size int
		fmt.Sscanf(strings.TrimRight(string(raw[off+124:off+136]), "\x00 "), "%o", &size)
		end := off + 512 + size + (512-size%512)%512
		out = append(out, tarSpan{off, end})
		off = end
	}
	return out
}

func mutateArchive(raw []byte, how string) ([]byte, error) {
	sp := tarSpans(raw)
	zeros := make([]byte, 1024)
	body := raw[:len(raw)-1024]
	hdr := func(i int, f func(h []byte)) []byte {
		f(raw[sp[i].off : sp[i].off+512])
		var h [512]byte
		copy(h[:], raw[sp[i].off:sp[i].off+512])
		tarSum(&h)
		copy(raw[sp[i].off:], h[:])
		return raw
	}
	switch how {
	case "":
		return raw, nil
	case "order":
		out := append([]byte{}, raw[:sp[1].off]...)
		out = append(out, raw[sp[2].off:sp[2].end]...)
		out = append(out, raw[sp[1].off:sp[1].end]...)
		return append(out, raw[sp[2].end:]...), nil
	case "extra_file":
		return append(append(append([]byte{}, body...), tarEntry("extra.bin", '0', []byte("x"))...), zeros...), nil
	case "missing_file":
		return append(append([]byte{}, raw[:sp[len(sp)-1].off]...), zeros...), nil
	case "duplicate_file":
		return append(append(append([]byte{}, body...), raw[sp[len(sp)-1].off:sp[len(sp)-1].end]...), zeros...), nil
	case "gnu_header":
		return hdr(1, func(h []byte) { copy(h[257:], "ustar  \x00") }), nil
	case "pax_header":
		return hdr(1, func(h []byte) { h[156] = 'x' }), nil
	case "symlink":
		return hdr(1, func(h []byte) { h[156] = '2'; copy(h[157:], "/etc/passwd") }), nil
	case "hardlink":
		return hdr(1, func(h []byte) { h[156] = '1'; copy(h[157:], "other") }), nil
	case "directory":
		return hdr(1, func(h []byte) { h[156] = '5' }), nil
	case "trailing_byte":
		return append(raw, 0), nil
	case "trailing_block":
		return append(raw, make([]byte, 512)...), nil
	case "one_zero_block":
		return raw[:len(raw)-512], nil
	case "bad_size":
		return hdr(1, func(h []byte) { copy(h[124:], "00000000001\x00") }), nil
	case "bad_hash":
		raw[sp[1].off+512] ^= 1
		return raw, nil
	case "pad_nonzero":
		raw[sp[1].end-1] = 1
		return raw, nil
	case "bad_checksum":
		raw[sp[1].off+300] = 1
		return raw, nil
	case "truncated":
		return raw[:sp[len(sp)-1].end-1], nil
	case "manifest_5_bytes":
		return append(append(tarEntry(manifest.ArchiveManifestName, '0', []byte("hello")), raw[sp[1].off:sp[len(sp)-1].end]...), zeros...), nil
	case "second_manifest":
		return hdr(0, func(h []byte) { copy(h[0:], "other.json") }), nil
	}
	return nil, fmt.Errorf("unknown archive mutation %q", how)
}

func runArchiveCase(c *ArchiveCase) string {
	kind := kindOf(c.Kind)
	m := &signv1.Manifest{Kind: kind, Version: c.Version, CreatedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt, MinVersion: c.MinVersion}
	content := map[string][]byte{}
	for _, f := range c.Files {
		b := archiveContent(f)
		content[f.Path] = b
		h := sha256.Sum256(b)
		m.Files = append(m.Files, &signv1.FileEntry{Path: f.Path, Sha256: h[:], Size: uint64(len(b))})
	}
	typ := manifest.ManifestPayloadType(kind)
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return err.Error()
	}
	signers := c.Signers
	if signers == nil {
		signers = []string{"o1", "o2"}
		if role, _ := manifest.RoleFor(typ); role == signv1.Role_ROLE_CATALOG {
			signers = []string{"c1"}
		}
	}
	signed := &signv1.Envelope{PayloadType: typ, Payload: payload}
	for _, n := range signers {
		priv, pub := vectorKey(n)
		signed.Signatures = append(signed.Signatures, &signv1.Signature{KeyId: pub.KeyId, Sig: ed25519.Sign(priv, manifest.SigningInput(typ, payload))})
	}
	mutate := c.Mutate
	if mutate == "bad_signature" {
		signed.Signatures[0].Sig[0] ^= 1
		mutate = ""
	}
	var buf bytes.Buffer
	open := func(p string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(content[p])), nil }
	if err := manifest.WriteArchive(&buf, signed, m, open); err != nil {
		return "writing the bundle: " + err.Error()
	}
	raw, err := mutateArchive(buf.Bytes(), mutate)
	if err != nil {
		return err.Error()
	}
	got, rerr := manifest.ReadArchive(bytes.NewReader(raw), vectorRoot(1<<40, 1<<40), kindOf(c.Want), c.Now,
		func(signv1.Kind) uint64 { return c.Highest },
		func(string, uint64) (io.WriteCloser, error) { return discardCloser{}, nil })
	if rerr == nil && c.NodeFiles {
		rerr = manifest.CheckNodeFiles(got)
	}
	return wireVerdict(c.Expect, rerr)
}

type discardCloser struct{}

func (discardCloser) Write(p []byte) (int, error) { return len(p), nil }
func (discardCloser) Close() error                { return nil }

// ---- root-chain -----------------------------------------------------------------

// RootChainCase is one case of root-chain (p6-ops 4.2 step 3). op "apply": a node holding root
// version `have` is sent the chain, and each envelope above its own version is checked with
// VerifyRoot and the deny list, in order; the refused one changes nothing, and what was applied
// before it stays. Expect gives the version held at the end. op "validate": a NodeConfig that
// carries `count` envelopes of `size` bytes each goes through wire.ValidateNodeConfig.
type RootChainCase struct {
	ID     string      `json:"id"`
	Why    string      `json:"why"`
	Op     string      `json:"op"`
	Have   uint64      `json:"have"`
	Deny   []string    `json:"deny"`
	Chain  []ChainStep `json:"chain"`
	Count  int         `json:"count"`
	Size   int         `json:"size"`
	Expect ChainExpect `json:"expect"`
}

// ChainStep is one envelope: the root version it carries, who signs it (default o1 and o2, the
// offline keys of the held root), and a variant of the new root: "" plain, "lab" (adds the key
// named lab as a root and bundle key), "no_threshold" (threshold 0), "garbage" (a payload that
// is no Root).
type ChainStep struct {
	Version uint64 `json:"version"`
	Signers string `json:"signers"`
	Variant string `json:"variant"`
}

// ChainExpect is a verdict and, for op apply, the root version the node holds afterwards.
type ChainExpect struct {
	OK            bool   `json:"ok"`
	Error         bool   `json:"error"`
	ErrorContains string `json:"error_contains"`
	Version       uint64 `json:"version"`
}

func (e ChainExpect) wire() WireExpect {
	return WireExpect{OK: e.OK, Error: e.Error, ErrorContains: e.ErrorContains}
}

func chainRoot(version uint64, variant string) *signv1.Root {
	r := vectorRoot(1<<40, 1<<40)
	r.Version = version
	switch variant {
	case "lab":
		_, pub := vectorKey("lab")
		r.Keys = append(r.Keys, pub)
		r.RootKeyIds = append(r.RootKeyIds, pub.KeyId)
		r.Roles[0].KeyIds = append(r.Roles[0].KeyIds, pub.KeyId)
	case "no_threshold":
		r.Threshold = 0
	}
	return r
}

func runRootChainGroup(t *testing.T, g *GroupFile) {
	var cases []RootChainCase
	if err := decodeStrict(g.Cases, &cases); err != nil {
		t.Fatalf("%s: %v", g.Group, err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			if msg := runRootChain(&c); msg != "" {
				t.Errorf("%s: %s\n  case: %s", c.ID, msg, c.Why)
			}
		})
	}
}

func runRootChain(c *RootChainCase) string {
	switch c.Op {
	case "validate":
		ip := []byte{10, 0, 0, 1}
		cfg := &hubv1.NodeConfig{DnsBindIp: ip, DnsAdvertisedIp: ip, ProxyBindIp: ip, ProxyAdvertisedIp: ip, Zones: []string{"dns.ctrlz.test"}, Mode: 1}
		for i := 0; i < c.Count; i++ {
			cfg.RootChain = append(cfg.RootChain, bytes.Repeat([]byte{1}, c.Size))
		}
		return wireVerdict(c.Expect.wire(), wire.ValidateNodeConfig(cfg))
	case "apply":
	default:
		return fmt.Sprintf("unknown op %q", c.Op)
	}
	// What travels in NodeConfig.root_chain is the marshalled Envelope, so the case goes through bytes.
	var chain [][]byte
	for _, s := range c.Chain {
		payload := []byte{0xff, 0xff, 0xff}
		if s.Variant != "garbage" {
			var err error
			var mo proto.MarshalOptions
			mo.Deterministic = true
			if payload, err = mo.Marshal(chainRoot(s.Version, s.Variant)); err != nil {
				return err.Error()
			}
		}
		step := &signv1.Envelope{PayloadType: manifest.TypeRoot, Payload: payload}
		names := s.Signers
		if names == "" {
			names = "o1,o2"
		}
		for _, n := range strings.Split(names, ",") {
			priv, pub := vectorKey(n)
			step.Signatures = append(step.Signatures, &signv1.Signature{KeyId: pub.KeyId, Sig: ed25519.Sign(priv, manifest.SigningInput(manifest.TypeRoot, payload))})
		}
		b, err := proto.Marshal(step)
		if err != nil {
			return err.Error()
		}
		chain = append(chain, b)
	}
	deny := map[string]bool{}
	for _, n := range c.Deny {
		_, pub := vectorKey(n)
		deny[string(pub.KeyId)] = true
	}
	cur := chainRoot(c.Have, "")
	var rerr error
	for _, b := range chain {
		item := &signv1.Envelope{}
		if err := proto.Unmarshal(b, item); err != nil {
			rerr = fmt.Errorf("a chain item is no envelope: %w", err)
			break
		}
		// An envelope at or below the node's own version is history, skipped unchecked: the node
		// has it already, and a chain of the newest 16 always overlaps what a current node holds.
		peek := &signv1.Root{}
		if proto.Unmarshal(item.Payload, peek) == nil && peek.Version != 0 && peek.Version <= cur.Version {
			continue
		}
		next, err := manifest.VerifyRoot(item, cur)
		if err != nil {
			rerr = err
			break
		}
		for _, k := range next.Keys {
			if deny[string(k.KeyId)] {
				rerr = fmt.Errorf("the root holds a lab key")
				break
			}
		}
		if rerr != nil {
			break
		}
		cur = next
	}
	if cur.Version != c.Expect.Version {
		return fmt.Sprintf("the node ends at root version %d, want %d", cur.Version, c.Expect.Version)
	}
	return wireVerdict(c.Expect.wire(), rerr)
}
