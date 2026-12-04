package bundle

import (
	"errors"
	"fmt"
	"os"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"
)

// Paths inside an Xray bundle (p4b-proxy 4.1 and 7.7). The upgrade installs bin/xray and nothing
// else; the licence and the notice travel with it because the binary is MPL-2.0.
const (
	XrayBinary  = "bin/xray"
	XrayLicence = "LICENSE"
	XrayNotice  = "NOTICE"

	// MaxXrayBinary is the largest bin/xray `ctrlz-node upgrade xray` installs. The builder
	// refuses a larger one so a release is never signed that every node would then refuse.
	MaxXrayBinary = 256 << 20
)

// XrayOptions are the inputs of BuildXray.
type XrayOptions struct {
	// Out is the bundle directory to create; it must not exist.
	Out string
	// Version is the Xray bundle number (the rollback floor of SC 13 for this kind, counted apart
	// from the node bundle's); MinVersion is as for a node bundle.
	Version, MinVersion  uint64
	CreatedAt, ExpiresAt int64
	// Tag is the Xray release, v<major>.<minor>.<patch>. It is signed: the node accepts the
	// bundle only for the release it was asked to install (the verifier's --tag).
	Tag string
	// Xray is the release binary as the Xray project ships it. Licence and Notice are optional.
	Xray, Licence, Notice string
}

// BuildXray writes an Xray bundle (bin/xray, and the licence and notice when given) and the
// unsigned KIND_XRAY manifest next to it, as Build does for a node bundle. It signs nothing.
//
// The manifest has no mode field: `ctrlz-node upgrade xray` installs the binary 0755, root-owned,
// whatever the file's mode was in the bundle.
func BuildXray(o XrayOptions) (*signv1.Manifest, error) {
	if o.Out == "" || o.Version == 0 || o.MinVersion > o.Version {
		return nil, errors.New("bundle: out, a version and a min_version not above it are required")
	}
	if !xrayschema.ValidReleaseTag(o.Tag) {
		return nil, errors.New("bundle: the tag is the Xray release, v<major>.<minor>.<patch>")
	}
	// Read everything before the directory is made, so a refusal leaves nothing behind.
	bin, err := readRegular(o.Xray)
	if err != nil {
		return nil, fmt.Errorf("bundle: xray: %w", err)
	}
	if len(bin) == 0 || len(bin) > MaxXrayBinary {
		return nil, errors.New("bundle: bin/xray is empty or over the size a node installs")
	}
	extra := map[string][]byte{}
	for path, src := range map[string]string{XrayLicence: o.Licence, XrayNotice: o.Notice} {
		if src == "" {
			continue
		}
		if extra[path], err = readRegular(src); err != nil {
			return nil, fmt.Errorf("bundle: %s: %w", path, err)
		}
	}
	if _, err := os.Lstat(o.Out); err == nil {
		return nil, errors.New("bundle: the output directory exists")
	}
	if err := os.MkdirAll(o.Out, 0o755); err != nil {
		return nil, err
	}
	w := &writer{out: o.Out}
	if err := w.put(XrayBinary, bin); err != nil {
		return nil, err
	}
	for path, b := range extra {
		if err := w.put(path, b); err != nil {
			return nil, err
		}
	}
	return w.finish(&signv1.Manifest{
		Kind: signv1.Kind_KIND_XRAY, Version: o.Version, CreatedAt: o.CreatedAt, ExpiresAt: o.ExpiresAt,
		MinVersion: o.MinVersion, Tag: o.Tag,
	})
}
