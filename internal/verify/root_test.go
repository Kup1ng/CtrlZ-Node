package verify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Node/internal/bundle"
	"github.com/Kup1ng/CtrlZ-Node/internal/labroot"
	"github.com/Kup1ng/CtrlZ-Node/internal/rootchain"
)

// ---- the shared root-chain vectors, through ctrlz-verify root ---------------------------------

// The vector group is the contract of p6-ops 4.2 step 3 for every holder of a root: the agent
// and this one-shot. The cases run twice: through rootchain.Apply on the wire bytes (all the
// apply cases, including the ones whose envelopes sit at or below the held version), and
// through the command itself, with the chain as files on disk and the verdict read from the
// exit code and from the root.json that is left behind.

type vecFile struct {
	Cases []vecCase `json:"cases"`
}

type vecCase struct {
	ID     string    `json:"id"`
	Why    string    `json:"why"`
	Op     string    `json:"op"`
	Have   uint64    `json:"have"`
	Deny   []string  `json:"deny"`
	Chain  []vecStep `json:"chain"`
	Expect struct {
		OK            bool   `json:"ok"`
		Error         bool   `json:"error"`
		ErrorContains string `json:"error_contains"`
		Version       uint64 `json:"version"`
	} `json:"expect"`
}

type vecStep struct {
	Version uint64 `json:"version"`
	Signers string `json:"signers"`
	Variant string `json:"variant"`
}

func vecKey(name string) (ed25519.PrivateKey, *signv1.PublicKey) {
	seed := sha256.Sum256([]byte("ctrlz-vector-key:" + name))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return priv, &signv1.PublicKey{KeyId: manifest.KeyID(pub), Ed25519: pub}
}

// vecRoot is the root of the vector files (shared/vectors vectorRoot and chainRoot).
func vecRoot(version uint64, variant string) *signv1.Root {
	var keys []*signv1.PublicKey
	for _, n := range []string{"o1", "o2", "o3", "p1", "c1"} {
		_, pub := vecKey(n)
		keys = append(keys, pub)
	}
	id := func(n string) []byte { _, p := vecKey(n); return p.KeyId }
	exp := int64(1 << 40)
	r := &signv1.Root{Version: version, ExpiresAt: exp, Keys: keys, Threshold: 2, RootKeyIds: [][]byte{id("o1"), id("o2"), id("o3")}, Roles: []*signv1.RoleGrant{
		{Role: signv1.Role_ROLE_BUNDLE, KeyIds: [][]byte{id("o1"), id("o2"), id("o3")}, Threshold: 2, ExpiresAt: exp},
		{Role: signv1.Role_ROLE_POLICY, KeyIds: [][]byte{id("p1")}, Threshold: 1, ExpiresAt: exp},
		{Role: signv1.Role_ROLE_CATALOG, KeyIds: [][]byte{id("c1")}, Threshold: 1, ExpiresAt: exp},
	}}
	switch variant {
	case "lab":
		_, pub := vecKey("lab")
		r.Keys = append(r.Keys, pub)
		r.RootKeyIds = append(r.RootKeyIds, pub.KeyId)
		r.Roles[0].KeyIds = append(r.Roles[0].KeyIds, pub.KeyId)
	case "no_threshold":
		r.Threshold = 0
	}
	return r
}

func vecEnvelope(t *testing.T, s vecStep) *signv1.Envelope {
	t.Helper()
	payload := []byte{0xff, 0xff, 0xff}
	if s.Variant != "garbage" {
		var err error
		if payload, err = (proto.MarshalOptions{Deterministic: true}).Marshal(vecRoot(s.Version, s.Variant)); err != nil {
			t.Fatal(err)
		}
	}
	env := &signv1.Envelope{PayloadType: manifest.TypeRoot, Payload: payload}
	names := s.Signers
	if names == "" {
		names = "o1,o2"
	}
	for _, n := range strings.Split(names, ",") {
		priv, pub := vecKey(n)
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: pub.KeyId, Sig: ed25519.Sign(priv, manifest.SigningInput(manifest.TypeRoot, payload))})
	}
	return env
}

func loadVectors(t *testing.T) []vecCase {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "shared", "vectors", "root-chain.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f vecFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	var out []vecCase
	for _, c := range f.Cases {
		if c.Op == "apply" {
			out = append(out, c)
		}
	}
	if len(out) != 13 {
		t.Fatalf("the group holds %d apply cases, this test was written for 13: read the new ones", len(out))
	}
	return out
}

// denyOf is the deny list of a case: a vector names keys, and a root that holds one is refused.
func denyOf(c vecCase) rootchain.Deny {
	banned := map[string]bool{}
	for _, n := range c.Deny {
		_, pub := vecKey(n)
		banned[string(pub.KeyId)] = true
	}
	return func(r *signv1.Root) error {
		for _, k := range r.Keys {
			if banned[string(k.KeyId)] {
				return fmt.Errorf("the root holds a lab key: %w", labroot.ErrLabRoot)
			}
		}
		return nil
	}
}

func TestVectorsThroughApply(t *testing.T) {
	for _, c := range loadVectors(t) {
		t.Run(c.ID, func(t *testing.T) {
			var wireItems [][]byte
			for _, s := range c.Chain {
				b, err := proto.Marshal(vecEnvelope(t, s))
				if err != nil {
					t.Fatal(err)
				}
				wireItems = append(wireItems, b)
			}
			items, err := rootchain.DecodeWire(wireItems)
			if err != nil {
				t.Fatal(err)
			}
			got, _, aerr := rootchain.Apply(vecRoot(c.Have, ""), items, denyOf(c))
			if got.Version != c.Expect.Version {
				t.Errorf("%s: ends at root version %d, want %d", c.Why, got.Version, c.Expect.Version)
			}
			if c.Expect.OK != (aerr == nil) {
				t.Fatalf("%s: error %v, want ok=%v", c.Why, aerr, c.Expect.OK)
			}
			if aerr != nil && !strings.Contains(aerr.Error(), c.Expect.ErrorContains) {
				t.Errorf("%s: error %q does not contain %q", c.Why, aerr, c.Expect.ErrorContains)
			}
		})
	}
}

// chainDir writes a case's envelopes as the agent does: protojson, <version>.json. A second
// envelope of the same version would overwrite the first and the test would no longer be the
// vector, so it stops.
func chainDir(t *testing.T, dir string, steps []vecStep) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		p := filepath.Join(dir, fmt.Sprintf("%d.json", s.Version))
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("two envelopes of version %d", s.Version)
		}
		raw, err := bundle.MarshalEnvelope(vecEnvelope(t, s))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func writeRootFile(t *testing.T, p string, r *signv1.Root) {
	t.Helper()
	b, err := protojson.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func heldVersion(t *testing.T, p string) uint64 {
	t.Helper()
	r, err := bundle.ReadRoot(p)
	if err != nil {
		t.Fatal(err)
	}
	return r.Version
}

func rootCmd(rootPath, chain string) []string {
	return []string{"root", "--root", rootPath, "--chain", chain}
}

func noDeny(*signv1.Root) error { return nil }

func TestVectorsThroughTheCommand(t *testing.T) {
	for _, c := range loadVectors(t) {
		t.Run(c.ID, func(t *testing.T) {
			d := t.TempDir()
			rootPath := filepath.Join(d, "etc", "root.json")
			if err := os.MkdirAll(filepath.Dir(rootPath), 0o755); err != nil {
				t.Fatal(err)
			}
			writeRootFile(t, rootPath, vecRoot(c.Have, ""))
			chain := filepath.Join(d, "keys", "roots")
			chainDir(t, chain, c.Chain)

			var out, errb bytes.Buffer
			code := mainWith(rootCmd(rootPath, chain), &out, &errb, denyOf(c))
			want := ExitOK
			if !c.Expect.OK {
				want = ExitChain
			}
			if code != want {
				t.Fatalf("%s: exit %d (%s), want %d", c.Why, code, errb.String(), want)
			}
			// The root on disk is the verdict: the vector says where the node ends.
			if got := heldVersion(t, rootPath); got != c.Expect.Version {
				t.Errorf("%s: root.json is version %d, want %d", c.Why, got, c.Expect.Version)
			}
			if got := strings.TrimSpace(out.String()); got != fmt.Sprint(c.Expect.Version) {
				t.Errorf("stdout %q, want the version held, %d", got, c.Expect.Version)
			}
			// Every applied envelope is kept root-owned beside root.json, and no other.
			for v := uint64(1); v <= 25; v++ {
				_, err := os.Stat(filepath.Join(d, "etc", "roots", fmt.Sprintf("%d.json", v)))
				applied := v > c.Have && v <= c.Expect.Version
				if applied != (err == nil) {
					t.Errorf("roots/%d.json present=%v, want %v", v, err == nil, applied)
				}
			}
			// The failure names a step and no content of an envelope.
			if code != ExitOK && !strings.Contains(errb.String(), "check failed: chain-") {
				t.Errorf("stderr %q does not name a chain step", errb.String())
			}
			// No temporary file stays behind.
			left, _ := filepath.Glob(filepath.Join(d, "etc", ".tmp-*"))
			more, _ := filepath.Glob(filepath.Join(d, "etc", "roots", ".tmp-*"))
			if len(left)+len(more) != 0 {
				t.Errorf("temporary files left: %v %v", left, more)
			}
			// A repeat changes nothing and is not an error when the chain was good.
			if c.Expect.OK {
				var o2, e2 bytes.Buffer
				if code := mainWith(rootCmd(rootPath, chain), &o2, &e2, denyOf(c)); code != ExitOK || heldVersion(t, rootPath) != c.Expect.Version {
					t.Errorf("a repeat run: exit %d, version %d", code, heldVersion(t, rootPath))
				}
			}
		})
	}
}

// The vectors give the refusals by their exact error; the command shows only a step name.
func TestChainStepNames(t *testing.T) {
	want := map[string]string{
		"rc-006": "chain-gap",
		"rc-007": "chain-gap",
		"rc-008": "chain-signatures",
		"rc-009": "chain-signatures",
		"rc-010": "chain-lab-key",
		"rc-012": "chain-malformed",
		"rc-013": "chain-malformed",
	}
	seen := 0
	for _, c := range loadVectors(t) {
		check, ok := want[c.ID]
		if !ok {
			continue
		}
		seen++
		t.Run(c.ID, func(t *testing.T) {
			d := t.TempDir()
			rootPath := filepath.Join(d, "root.json")
			writeRootFile(t, rootPath, vecRoot(c.Have, ""))
			chainDir(t, filepath.Join(d, "c"), c.Chain)
			var out, errb bytes.Buffer
			if code := mainWith(rootCmd(rootPath, filepath.Join(d, "c")), &out, &errb, denyOf(c)); code != ExitChain {
				t.Fatalf("exit %d", code)
			}
			if !strings.HasSuffix(strings.TrimSpace(errb.String()), "check failed: "+check) {
				t.Errorf("stderr %q, want step %s", errb.String(), check)
			}
		})
	}
	if seen != len(want) {
		t.Fatalf("%d of %d cases found", seen, len(want))
	}
}

// ---- what the shared vectors cannot see: the files, the root and this build's deny list --------

func oneStepRoot(t *testing.T) (dir, rootPath, chain string) {
	t.Helper()
	dir = t.TempDir()
	rootPath = filepath.Join(dir, "root.json")
	chain = filepath.Join(dir, "keys", "roots")
	writeRootFile(t, rootPath, vecRoot(1, ""))
	chainDir(t, chain, []vecStep{{Version: 2}})
	return
}

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Main(append([]string{"root"}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

// A chain never lowers the root. An envelope at the held version or below it, however well
// signed, changes nothing and the root file is not even rewritten.
func TestChainNeverMovesBackwards(t *testing.T) {
	d := t.TempDir()
	rootPath := filepath.Join(d, "root.json")
	writeRootFile(t, rootPath, vecRoot(5, ""))
	before, _ := os.ReadFile(rootPath)
	chain := filepath.Join(d, "c")
	chainDir(t, chain, []vecStep{{Version: 2}, {Version: 3}, {Version: 5}})
	var out, errb bytes.Buffer
	if code := mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	after, _ := os.ReadFile(rootPath)
	if !bytes.Equal(before, after) || heldVersion(t, rootPath) != 5 {
		t.Fatal("root.json changed for envelopes at or below the held version")
	}
	if _, err := os.Stat(filepath.Join(d, "roots")); err == nil {
		t.Fatal("a roots directory was made for a chain that applied nothing")
	}
}

// A chain that is absent is an empty chain: a node whose root never rotated has none.
func TestChainAbsentOrEmpty(t *testing.T) {
	d := t.TempDir()
	rootPath := filepath.Join(d, "root.json")
	writeRootFile(t, rootPath, vecRoot(1, ""))
	var out, errb bytes.Buffer
	if code := mainWith(rootCmd(rootPath, filepath.Join(d, "none")), &out, &errb, noDeny); code != ExitOK || strings.TrimSpace(out.String()) != "1" {
		t.Fatalf("absent chain: exit %d, out %q", code, out.String())
	}
	if err := os.Mkdir(filepath.Join(d, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := mainWith(rootCmd(rootPath, filepath.Join(d, "empty")), &out, &errb, noDeny); code != ExitOK || strings.TrimSpace(out.String()) != "1" {
		t.Fatalf("empty chain: exit %d", code)
	}
}

func TestRootUnreadableOrMalformed(t *testing.T) {
	d := t.TempDir()
	_, _, chain := oneStepRoot(t)
	var out, errb bytes.Buffer
	if code := mainWith(rootCmd(filepath.Join(d, "absent.json"), chain), &out, &errb, noDeny); code != ExitRoot {
		t.Fatalf("absent root: exit %d", code)
	}
	bad := filepath.Join(d, "bad.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := mainWith(rootCmd(bad, chain), &out, &errb, noDeny); code != ExitRoot {
		t.Fatalf("malformed root: exit %d", code)
	}
}

func TestRootUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"--root", "x"}, {"--chain", "x"}, {"--root", "x", "--chain", "y", "extra"}, {"--bogus"}} {
		if code, _, _ := run(t, args...); code != ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, ExitUsage)
		}
	}
}

// Names that are not <digits>.json are not chain files, and a file is read only up to its cap.
func TestChainFileCapsAndNames(t *testing.T) {
	_, rootPath, chain := oneStepRoot(t)
	for _, n := range []string{"notes.txt", "2.json.bak", "x2.json", "-3.json", "02x.json"} {
		if err := os.WriteFile(filepath.Join(chain, n), []byte("garbage"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out, errb bytes.Buffer
	if code := mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny); code != ExitOK || heldVersion(t, rootPath) != 2 {
		t.Fatalf("names that are no chain file stopped the walk: exit %d %s", code, errb.String())
	}

	// Version 3 is a file over the cap: the walk ends there, version 2 stays.
	if err := os.WriteFile(filepath.Join(chain, "3.json"), bytes.Repeat([]byte(" "), MaxChainFile+1), 0o644); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	if code := mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny); code != ExitChain || !strings.HasSuffix(strings.TrimSpace(errb.String()), "chain-file") {
		t.Fatalf("an oversize file: exit %d %s", code, errb.String())
	}
	if heldVersion(t, rootPath) != 2 {
		t.Fatal("the root moved on a refused file")
	}
	// A file that is no envelope is refused the same way.
	if err := os.WriteFile(filepath.Join(chain, "3.json"), []byte(`{"payload":"!!"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	if code := mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny); code != ExitChain {
		t.Fatalf("a file that is no envelope: exit %d", code)
	}
}

// A good prefix is applied even when a later file cannot be read: the root is trusted step by
// step. Here 2 is good and 3 is junk.
func TestGoodPrefixSurvivesAFileFault(t *testing.T) {
	d, rootPath, chain := oneStepRoot(t)
	if err := os.WriteFile(filepath.Join(chain, "3.json"), []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny); code != ExitChain {
		t.Fatalf("exit %d", code)
	}
	if heldVersion(t, rootPath) != 2 || strings.TrimSpace(out.String()) != "2" {
		t.Fatalf("version %d, stdout %q: the good envelope before the junk was not applied", heldVersion(t, rootPath), out.String())
	}
	if _, err := os.Stat(filepath.Join(d, "roots", "2.json")); err != nil {
		t.Fatal(err)
	}
}

// A directory stuffed with names must not make root work without bound.
func TestChainDirTooLarge(t *testing.T) {
	_, rootPath, chain := oneStepRoot(t)
	for i := 0; i < maxChainEntries+5; i++ {
		if err := os.WriteFile(filepath.Join(chain, fmt.Sprintf("junk-%d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out, errb bytes.Buffer
	if code := mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny); code != ExitChain || !strings.HasSuffix(strings.TrimSpace(errb.String()), "chain-dir-too-large") {
		t.Fatalf("exit %d %s", code, errb.String())
	}
	if heldVersion(t, rootPath) != 1 {
		t.Fatal("the root moved with a directory that was refused")
	}
}

// When root.json cannot be replaced the command says so and root.json is untouched: here the
// history directory cannot be made because a file stands where it should be.
func TestWriteFailureLeavesTheRoot(t *testing.T) {
	d, rootPath, chain := oneStepRoot(t)
	if err := os.WriteFile(filepath.Join(d, "roots"), []byte("in the way"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(rootPath)
	var out, errb bytes.Buffer
	if code := mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny); code != ExitRoot || !strings.HasSuffix(strings.TrimSpace(errb.String()), "root-write") {
		t.Fatalf("exit %d %s", code, errb.String())
	}
	after, _ := os.ReadFile(rootPath)
	if !bytes.Equal(before, after) {
		t.Fatal("root.json changed although its history could not be kept")
	}
	if strings.TrimSpace(out.String()) != "1" {
		t.Fatalf("stdout %q: the version held is still 1", out.String())
	}
}

// The root written is one the manifest check reads back, and the history file is the signed
// step. Without this a rotation could write a file that the very next step of the upgrade cannot
// read.
func TestRotatedRootIsReadableByTheManifestCheck(t *testing.T) {
	d, rootPath, chain := oneStepRoot(t)
	var out, errb bytes.Buffer
	if code := mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny); code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	r, err := bundle.ReadRoot(rootPath)
	if err != nil || r.Version != 2 || !proto.Equal(r, vecRoot(2, "")) {
		t.Fatalf("the written root is not the one the envelope carries: %v", err)
	}
	env, err := bundle.ReadEnvelope(filepath.Join(d, "roots", "2.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manifest.VerifyRoot(env, vecRoot(1, "")); err != nil {
		t.Fatalf("roots/2.json is not the signed step: %v", err)
	}
}

// ---- this build's deny list (labroot), through Main -------------------------------------------

// A root that names a lab key is no starting point: the lab keys are published, so a chain from
// it would let anyone rotate the node. A lab build accepts it, which is all the tag changes.
func TestLabRootIsNoStartingPoint(t *testing.T) {
	d := t.TempDir()
	rootPath := filepath.Join(d, "root.json")
	raw, err := os.ReadFile(filepath.Join("..", "labroot", "testdata", "root.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errs := run(t, "--root", rootPath, "--chain", filepath.Join(d, "none"))
	if labroot.Lab {
		if code != ExitOK {
			t.Fatalf("lab build refused the lab root: %d %s", code, errs)
		}
		return
	}
	if code != ExitRoot || !strings.HasSuffix(strings.TrimSpace(errs), "root-lab-key") {
		t.Fatalf("exit %d %q, want the lab root refused", code, errs)
	}
}

// A rotation that brings a lab key in is refused by the deny list the program really has, not
// by a list a test made up. The new root is a good rotation in every other respect.
func TestRotationToALabKeyIsRefusedByBuild(t *testing.T) {
	d := t.TempDir()
	rootPath := filepath.Join(d, "root.json")
	writeRootFile(t, rootPath, vecRoot(1, ""))
	seed, err := bundle.ReadSeed(filepath.Join("..", "labroot", "testdata", "root-1.seed"))
	if err != nil {
		t.Fatal(err)
	}
	labPub := seed.Public().(ed25519.PublicKey)
	next := vecRoot(2, "")
	k := &signv1.PublicKey{KeyId: manifest.KeyID(labPub), Ed25519: labPub}
	next.Keys = append(next.Keys, k)
	next.RootKeyIds = append(next.RootKeyIds, k.KeyId)
	next.Roles[0].KeyIds = append(next.Roles[0].KeyIds, k.KeyId)
	payload, err := (proto.MarshalOptions{Deterministic: true}).Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	env := &signv1.Envelope{PayloadType: manifest.TypeRoot, Payload: payload}
	for _, n := range []string{"o1", "o2"} {
		priv, pub := vecKey(n)
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: pub.KeyId, Sig: ed25519.Sign(priv, manifest.SigningInput(manifest.TypeRoot, payload))})
	}
	chain := filepath.Join(d, "c")
	if err := os.Mkdir(chain, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, _ := bundle.MarshalEnvelope(env)
	if err := os.WriteFile(filepath.Join(chain, "2.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errs := run(t, "--root", rootPath, "--chain", chain)
	if labroot.Lab {
		if code != ExitOK || heldVersion(t, rootPath) != 2 {
			t.Fatalf("lab build: exit %d %s", code, errs)
		}
		return
	}
	if code != ExitChain || !strings.HasSuffix(strings.TrimSpace(errs), "chain-lab-key") || heldVersion(t, rootPath) != 1 {
		t.Fatalf("exit %d %q version %d: a lab key got into the root", code, errs, heldVersion(t, rootPath))
	}
}

// A nil deny list in AdvanceRoot is this build's list, not "no list".
func TestAdvanceRootDefaultsToTheBuildDenyList(t *testing.T) {
	d := t.TempDir()
	rootPath := filepath.Join(d, "root.json")
	raw, err := os.ReadFile(filepath.Join("..", "labroot", "testdata", "root.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = AdvanceRoot(RootOptions{RootPath: rootPath, ChainDir: filepath.Join(d, "none")})
	if labroot.Lab != (err == nil) {
		t.Fatalf("lab=%v err=%v", labroot.Lab, err)
	}
}

// A node that missed more rotations than one pass reads (rootchain.MaxItems) still ends on the
// newest root in one run, with exit 0: stopping at the 16th would leave the manifest check
// that follows to fail under keys the root does not hold yet.
func TestLongChainIsAppliedToTheEnd(t *testing.T) {
	d := t.TempDir()
	rootPath := filepath.Join(d, "root.json")
	writeRootFile(t, rootPath, vecRoot(2, ""))
	chain := filepath.Join(d, "c")
	var steps []vecStep
	for v := uint64(3); v <= 40; v++ {
		steps = append(steps, vecStep{Version: v})
	}
	chainDir(t, chain, steps)
	var out, errb bytes.Buffer
	if code := mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if got := heldVersion(t, rootPath); got != 40 || strings.TrimSpace(out.String()) != "40" {
		t.Fatalf("root.json is version %d, stdout %q, want 40", got, out.String())
	}
	if _, err := os.Stat(filepath.Join(d, "roots", "40.json")); err != nil {
		t.Errorf("the last envelope was not kept: %v", err)
	}
}
