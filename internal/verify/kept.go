package verify

import (
	"errors"
	"path/filepath"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Node/internal/bundle"
)

// ExitKept is a kept copy that root alone does not own and may not write, or one that is not the
// version asked for (p7-admin-ops 10.3 step 4).
const ExitKept = 16

// KeptOptions say which kept copy to check.
type KeptOptions struct {
	// Dir is /var/lib/ctrlz-upgrade/node/<version>.
	Dir string
	// Version is the version the copy must be.
	Version uint64
	// Owner is the one user id that may own the copy and write it: 0 in production. A test that does
	// not run as root names its own.
	Owner uint32
}

// Kept checks a root-owned copy of an installed node bundle before a rollback installs from it. It
// is not a second verification of the signature: the signature, the expiry and the floor passed when
// the copy was made, and a manifest that was good then may expire, or fall below a floor or a root,
// a year later. What can have changed since is the copy itself, so this asks the two questions the
// copy can answer alone: that nobody but root owns it or may write it (an entry that the agent, or
// any account, could have touched is not a copy of what ran), and that every file in it is what its
// own manifest lists, by size and SHA-256, with nothing extra.
func Kept(o KeptOptions) (*signv1.Manifest, error) {
	if err := keptOwnership(o.Dir, o.Owner); err != nil {
		return nil, fail(ExitKept, "kept-ownership", err)
	}
	signed, err := bundle.ReadEnvelope(filepath.Join(o.Dir, bundle.ManifestFile))
	if err != nil {
		return nil, fail(ExitManifest, "manifest-readable", err)
	}
	m := &signv1.Manifest{}
	if err := proto.Unmarshal(signed.Payload, m); err != nil {
		return nil, fail(ExitManifest, "manifest-malformed", err)
	}
	if err := manifest.CheckManifest(m); err != nil {
		return nil, fail(ExitManifest, "manifest-malformed", err)
	}
	if m.Kind != signv1.Kind_KIND_NODE {
		return nil, fail(ExitManifest, "manifest-kind", errors.New("not a node bundle"))
	}
	if m.Version != o.Version {
		return nil, fail(ExitKept, "kept-version", errors.New("the copy is of another version"))
	}
	if err := Dir(m, o.Dir); err != nil {
		return nil, err
	}
	return m, nil
}
