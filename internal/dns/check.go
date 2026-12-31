package dns

import (
	"encoding/hex"
	"errors"
	"sort"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/policy"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
)

// The check a new build makes of the policy a node serves, before it is installed
// (p7-admin-ops 10.3): a build that refuses what the installed one reads would cut every
// Endpoint that binds it, and the watch of an upgrade does not see that.

// CheckImage reads every profile of img and compiles every Endpoint the way dns does, and
// returns a line for each thing this build refuses: "blob <hash>" or "record <endpoint id>",
// sorted. A file that is not there or does not hash to its name is not a verdict of the
// build and is left out, as is an Endpoint the image already marks Degraded.
func CheckImage(img *image.Image, profiles *policy.Profiles) []string {
	sv := NewServing(img, profiles, nil)
	refused := map[string]bool{}
	for _, h := range img.ProfileHashes() {
		var be *policy.BlobError
		if _, err := sv.loader.Profile(h); errors.As(err, &be) && be.Why == policy.BlobRefused {
			refused["blob "+hex.EncodeToString(h[:])] = true
		}
	}
	for _, id := range img.EndpointIDs() {
		e, ok := img.ByEndpointID(id)
		if !ok || e.Degraded {
			continue
		}
		if why := sv.checkOne(e, id); why == sock.CutRecord {
			refused["record "+hex.EncodeToString(id[:])] = true
		}
	}
	out := make([]string, 0, len(refused))
	for l := range refused {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

// checkOne compiles one Endpoint and returns why it would be cut, "" when it would not. A
// panic is the record's verdict: dns cuts such an Endpoint.
func (s *Serving) checkOne(e *image.Endpoint, id [16]byte) (why string) {
	defer func() {
		if recover() != nil {
			why = sock.CutRecord
		}
	}()
	return s.compile(e, id).why
}
