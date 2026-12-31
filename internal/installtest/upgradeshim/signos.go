package main

import (
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Node/internal/bundle"
)

// signOS writes dir/manifest.json over the files of dir as the os_debs set of version v, signed with
// the lab seeds given. The release tool that makes such a set is the Panel's and ctrlz-bundle builds
// only node and Xray bundles, so the container scenarios sign the packages they build themselves here.
func signOS(dir, version string, seeds []string) error {
	v, err := strconv.ParseUint(version, 10, 64)
	if err != nil || v == 0 || len(seeds) == 0 {
		return errors.New("usage: upgradeshim sign-os DIR VERSION SEED...")
	}
	m := &signv1.Manifest{Kind: signv1.Kind_KIND_OS_DEBS, Version: v, MinVersion: 1, CreatedAt: 1,
		ExpiresAt: time.Now().Add(24 * time.Hour).Unix()}
	// WalkDir gives the names in order, which is what a manifest lists them in.
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil || rel == bundle.ManifestFile {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		m.Files = append(m.Files, &signv1.FileEntry{Path: filepath.ToSlash(rel), Sha256: sum[:], Size: uint64(len(b))})
		return nil
	})
	if err != nil {
		return err
	}
	if err := manifest.CheckManifest(m); err != nil {
		return err
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return err
	}
	e := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(m.Kind), Payload: payload}
	for _, s := range seeds {
		k, err := bundle.ReadSeed(s)
		if err != nil {
			return err
		}
		bundle.Sign(e, k)
	}
	raw, err := bundle.MarshalEnvelope(e)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, bundle.ManifestFile), raw, 0o644)
}
