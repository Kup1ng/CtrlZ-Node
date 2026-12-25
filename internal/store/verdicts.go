package store

// The record of refused blobs (Applied.Decoder, Refused, Blocked; p4-nodes 7.2a) is a file
// of its own beside the state, state/verdicts-<SHA-256 of the state.bin it belongs to>.
//
// It is not part of state.bin because the build before this one must still read that file
// after a rollback: it would set a file of a later version aside, lose every binding it
// held, and on catching up serve an Endpoint whose put it refuses with no filter. An older
// build ignores this file, and once it has written a state of its own the name no longer
// matches, so verdicts are never read against a state they were not saved with.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
)

const (
	verdictPrefix = "verdicts-"
	verdictMagic  = "CZVD"
	verdictVer    = 1
)

func verdictName(state [32]byte) string { return verdictPrefix + HashHex(state) }

func encodeVerdicts(a *Applied) ([]byte, error) {
	e := &enc{}
	e.u32(verdictVer)
	e.bytes([]byte(a.Decoder))
	e.u32(uint32(len(a.Refused)))
	for _, h := range sortedKeys32(a.Refused) {
		if err := e.msg(a.Refused[h]); err != nil {
			return nil, err
		}
	}
	e.u32(uint32(len(a.Blocked)))
	for _, k := range sortedKeys16(a.Blocked) {
		if err := e.msg(a.Blocked[k]); err != nil {
			return nil, err
		}
	}
	return fsx.Seal(verdictMagic, e.b), nil
}

// decodeVerdicts fills a from the file, all of it or nothing.
func decodeVerdicts(file []byte, a *Applied) error {
	body, err := fsx.Unseal(verdictMagic, file)
	if err != nil {
		return err
	}
	d := &dec{b: body}
	if ver := d.u32(); d.err == nil && ver != verdictVer {
		return fmt.Errorf("state: verdicts of version %d, want %d", ver, verdictVer)
	}
	got := &Applied{Decoder: string(d.bytes())}
	for i, n := 0, d.count(4); i < n && d.err == nil; i++ {
		ref := &policyv1.BlobRef{}
		d.msg(ref)
		if d.err == nil && len(ref.Hash) == 32 {
			setRefused(got, [32]byte(ref.Hash), ref)
		} else if d.err == nil {
			d.err = errors.New("state: refused ref without a hash")
		}
	}
	for i, n := 0, d.count(4); i < n && d.err == nil; i++ {
		ep := &policyv1.EndpointRecord{}
		d.msg(ep)
		if d.err == nil && len(ep.EndpointId) == 16 {
			setBlocked(got, [16]byte(ep.EndpointId), ep)
		} else if d.err == nil {
			d.err = errors.New("state: blocked endpoint without an id")
		}
	}
	if d.err == nil && len(d.b) != 0 {
		d.err = errors.New("state: trailing bytes")
	}
	if d.err != nil {
		return d.err
	}
	a.Decoder, a.Refused, a.Blocked = got.Decoder, got.Refused, got.Blocked
	return nil
}

// loadVerdicts adds to a the verdicts saved with the state file of this hash. Without
// them (an older build wrote the state, or the file is damaged) Decoder stays empty, so
// every verdict is looked at again, and what can be recovered of Blocked is. The error is
// for a file that is there and cannot be used.
func (r *Root) loadVerdicts(a *Applied, state [32]byte) error {
	b, err := os.ReadFile(r.Path(DirState, verdictName(state)))
	if err == nil {
		if err = decodeVerdicts(b, a); err == nil {
			return nil
		}
	}
	blockedFromDegraded(a)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// dropVerdictsBut deletes the verdicts of earlier states, after the state file that needs
// none of them is in place. A failure leaves a small file that the next write removes.
func (r *Root) dropVerdictsBut(keep string) {
	ents, err := os.ReadDir(r.Path(DirState))
	if err != nil {
		return
	}
	for _, e := range ents {
		if n := e.Name(); n != keep && strings.HasPrefix(n, verdictPrefix) && !e.IsDir() {
			_ = os.Remove(r.Path(DirState, n))
		}
	}
}
