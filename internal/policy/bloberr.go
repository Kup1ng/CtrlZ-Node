package policy

import (
	"crypto/sha256"
	"errors"
	"io/fs"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

// Why a profile cannot be used, and how long the loader remembers it (p4-nodes 7.6a). An
// Endpoint with such a profile has its DNS cut, so one bad read must not be believed, and a
// file that is bad must not be read again by every query.

// BlobWhy says why a profile blob cannot be used. Its String goes to the agent and into the
// trace of a Domain Test, so it is one of a closed set of words.
type BlobWhy uint8

const (
	// BlobMissing is a hash with no file, or one the image does not list.
	BlobMissing BlobWhy = iota + 1
	// BlobDamaged is a file whose bytes do not hash to its name.
	BlobDamaged
	// BlobUnreadable is a read that failed for a reason that is not about the blob (descriptor
	// limit, memory, I/O error).
	BlobUnreadable
	// BlobRefused is a file that holds the bytes the panel named and that blob.Open refuses.
	// Only another build of the node can give another answer.
	BlobRefused
)

// String is the word of the reason.
func (w BlobWhy) String() string {
	switch w {
	case BlobMissing:
		return "missing"
	case BlobDamaged:
		return "damaged"
	case BlobUnreadable:
		return "unreadable"
	case BlobRefused:
		return "refused"
	}
	return "unknown"
}

const (
	// rereadAfter is the pause before the one second read of a file that did not give its
	// profile. It is long enough for a passing shortage of descriptors or memory, and short
	// enough that only the first query of an Endpoint feels it.
	rereadAfter = 50 * time.Millisecond
	// HoldUnreadable is how long a failed read is remembered for its hash. It is short: the
	// cause passes by itself and the Endpoints of this hash are cut meanwhile. Provisional.
	HoldUnreadable = time.Second
	// HoldBad is how long a missing or damaged file is remembered. A blob can be 64 MiB, so
	// without it every query of every Endpoint that binds one bad file would read and hash
	// it. A file the agent repairs is served this much late at most. Provisional.
	HoldBad = 5 * time.Second
	// maxHeld bounds the remembered failures. Past it they are all forgotten, which costs
	// reads and never an answer.
	maxHeld = 4096
)

// BlobError is a profile that cannot be used. errors.Is matches ErrBlobUnreadable for a failed
// read and ErrBlobMissing for every other reason.
type BlobError struct {
	Hash [32]byte
	Why  BlobWhy
	// Code is the decoder's code of a refused blob.
	Code reason.Code
	// Until is when another try can give another answer. It is zero when none can while this
	// image (a hash it does not list) or this process (a refused blob) lasts.
	Until time.Time
}

// Error implements error.
func (e *BlobError) Error() string { return "policy: profile blob " + e.Why.String() }

// Is lets a caller ask for the two classes without knowing the type.
func (e *BlobError) Is(target error) bool {
	if e.Why == BlobUnreadable {
		return target == ErrBlobUnreadable
	}
	return target == ErrBlobMissing
}

// heldFailure is a remembered failure and the file it was read from: another image may name
// another file for the hash, which has not failed.
type heldFailure struct {
	file string
	err  *BlobError
}

// Now is the clock the holds are judged by. A caller that caches a failure until BlobError.Until
// must ask this clock and no other.
func (p *Profiles) Now() time.Time { return p.now() }

// SetClock replaces the clock of the holds. It is for tests and must be called before the first
// load.
func (p *Profiles) SetClock(now func() time.Time) { p.now = now }

// heldLocked is the remembered failure of h that still counts for file, or nil.
func (p *Profiles) heldLocked(h [32]byte, file string) *BlobError {
	f, ok := p.failed[h]
	if !ok || f.file != file {
		return nil
	}
	if !f.err.Until.IsZero() && !p.now().Before(f.err.Until) {
		delete(p.failed, h)
		return nil
	}
	return f.err
}

func (p *Profiles) holdLocked(h [32]byte, file string, e *BlobError) {
	if len(p.failed) >= maxHeld {
		clear(p.failed)
	}
	p.failed[h] = heldFailure{file: file, err: e}
}

// newBlobError is the failure of a load made now.
func (p *Profiles) newBlobError(h [32]byte, why BlobWhy, code reason.Code) *BlobError {
	e := &BlobError{Hash: h, Why: why, Code: code}
	switch why {
	case BlobUnreadable:
		e.Until = p.now().Add(HoldUnreadable)
	case BlobMissing, BlobDamaged:
		e.Until = p.now().Add(HoldBad)
	}
	return e
}

// load reads a profile, a second time when the first answer may be wrong: a single failed read
// would otherwise cut every Endpoint of the profile. A file that is absent is not read again
// (nothing on this node writes one in 50 ms), nor is a refused one (its bytes are proven).
func (p *Profiles) load(file string, h [32]byte) (*blob.Profile, BlobWhy, reason.Code) {
	pr, why, code := readProfile(p.read, file, h)
	if why == BlobUnreadable || why == BlobDamaged {
		p.wait(rereadAfter)
		pr, why, code = readProfile(p.read, file, h)
	}
	return pr, why, code
}

// readProfile reads and checks one blob file; why is zero when pr is good. The hash is computed
// apart only for a file that blob.Open refused, to tell rot from bytes the decoder will never
// take.
func readProfile(read func(string) ([]byte, error), file string, h [32]byte) (pr *blob.Profile, why BlobWhy, code reason.Code) {
	raw, err := read(file)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, BlobMissing, ""
		}
		return nil, BlobUnreadable, ""
	}
	pr, err = blob.Open(raw)
	if err != nil {
		if sha256.Sum256(raw) != h {
			return nil, BlobDamaged, ""
		}
		return nil, BlobRefused, reason.CodeOf(err)
	}
	if pr.Hash() != h {
		return nil, BlobDamaged, ""
	}
	return pr, 0, ""
}
