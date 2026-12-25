package skew

import (
	"fmt"

	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/policy"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
)

// Decisions is what the image under imagesDir decides for the Endpoints and names of the scenario,
// read with the reader and the compiler of the release that runs it. It is what a test compares
// between two releases where no DNS role runs: the policy level of the same questions.
func Decisions(imagesDir string) (map[string]string, error) {
	im, err := image.OpenCurrent(imagesDir)
	if err != nil {
		return nil, fmt.Errorf("skew: open the image: %w", err)
	}
	profiles := policy.NewProfiles(64).Bind(im.ProfilePath)
	env := &sharedpolicy.Env{NeverProxied: func(names.Name) bool { return false }}
	out := map[string]string{}
	for _, n := range Endpoints() {
		var id [16]byte
		copy(id[:], EndpointID(n))
		ep, ok := im.ByEndpointID(id)
		for _, name := range []string{NameBlocked, NameTheirs, NameAllowed, NameLater} {
			k := Question{Endpoint: n, Name: name}.Key()
			if !ok {
				out[k] = "no Endpoint"
				continue
			}
			view, err := policy.CompileEndpoint(ep.Record, profiles)
			if err != nil {
				out[k] = "does not compile"
				continue
			}
			res := sharedpolicy.Pre(&sharedpolicy.Input{Name: names.MustString(name), QType: 1, Now: 1, EndpointID: id}, view.Base, env)
			out[k] = fmt.Sprintf("admin=%d degraded=%v done=%v action=%d", ep.Record.AdminState, ep.Degraded, res.Done, res.Final.Action)
		}
	}
	return out, nil
}
