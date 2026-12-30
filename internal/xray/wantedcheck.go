package xray

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
)

// MaxWantedBytes is the most `ctrlz-node upgrade xray` reads of wanted.json (7.7 step 3).
const MaxWantedBytes = 3 << 20

// CheckWanted is the test of 7.7 step 3: every config in wanted.json is checked against the
// allow-list of `version` and then given alone to `xray run -test` of that release, rendered
// the way a slot renders it. It returns the ids (hex) the release refuses. An error means the
// test could not be made (an unreadable file, ctrlz-xrayctl not answering), which says nothing
// of any config, so the upgrade stops and no id is blamed.
//
// The base is a bare one (no blocked ranges beyond the non-public ones): a config is judged for
// what the release parses, and the ranges only decide what `direct` later refuses.
func CheckWanted(ctx context.Context, ctl Ctl, layout xrayrun.Layout, unbound, version string, wanted []byte) ([]string, error) {
	if len(wanted) > MaxWantedBytes {
		return nil, errors.New("xray: wanted.json is over its size")
	}
	var w wantedFile
	if len(bytes.TrimSpace(wanted)) != 0 {
		if err := json.Unmarshal(wanted, &w); err != nil {
			return nil, errors.New("xray: wanted.json does not parse")
		}
	}
	// wanted.json is the agent's file, and the ids go to a root terminal and to xray.failed: each
	// must be the 16-byte id as lowercase hex, and there are never more configs than a node holds.
	if len(w.Configs) > sock.MaxLocationConfigs {
		return nil, errors.New("xray: wanted.json holds too many configs")
	}
	for _, c := range w.Configs {
		if !validConfigID(c.ID) {
			return nil, errors.New("xray: wanted.json holds a config id that is not 32 hex characters")
		}
	}
	tbl, err := xrayschema.For(version)
	if err != nil {
		return nil, fmt.Errorf("xray: this build has no allow list for %s", version)
	}
	base := testBase(layout, unbound)
	var failed []string
	for _, c := range w.Configs {
		res := tbl.Check(c.Fragment, c.Accepted)
		if !res.OK() {
			failed = append(failed, c.ID)
			continue
		}
		rec := runRec{ID: c.ID, Gen: 1, Port: FirstPort, Outs: len(outboundsOf(res.Normalized)),
			Frag: res.Normalized, Location: c.Location, Priority: c.Priority, Accepted: c.Accepted}
		cfg, err := slotConfig(base, []runRec{rec})
		if err != nil {
			failed = append(failed, c.ID)
			continue
		}
		if err := ctl.Do(ctx, sock.CtlRun{Version: version, Op: sock.OpTest, Stdin: cfg}); err != nil {
			if binaryRefused(err) {
				failed = append(failed, c.ID)
				continue
			}
			return nil, errors.New("xray: the test of a config could not be made")
		}
	}
	return failed, nil
}

// testBase is the base that the upgrade command renders its tests from.
func testBase(layout xrayrun.Layout, unbound string) baseInput {
	if unbound == "" {
		unbound = "127.0.0.10:5300"
	}
	return baseInput{Slot: "a", APISock: layout.APISock("a"), Unbound: unbound, Blocked: blockedRanges(nil)}
}

// CheckRelease has ctrlz-xrayctl test, by `version`, the configuration of a slot with no
// config: what `upgrade xray` proves whether or not any config is wanted. Without it a
// control service that does not know the release went unnoticed on a node with no config,
// and the first one pasted then waited for ever. The errors are for the operator's terminal.
func CheckRelease(ctx context.Context, ctl Ctl, layout xrayrun.Layout, unbound, version string) error {
	cfg, err := slotConfig(testBase(layout, unbound), nil)
	if err != nil {
		return errors.New("xray: the base configuration does not render")
	}
	err = ctl.Do(ctx, sock.CtlRun{Version: version, Op: sock.OpTest, Stdin: cfg})
	switch {
	case err == nil:
		return nil
	case releaseRefused(err):
		return fmt.Errorf("xray: ctrlz-xrayctl does not accept %s although xray.allow names it: run `systemctl restart ctrlz-xrayctl`, then this command again", version)
	case binaryMissing(err):
		return fmt.Errorf("xray: ctrlz-xrayctl cannot run the binary of %s", version)
	case binaryRefused(err):
		return fmt.Errorf("xray: %s refuses the base configuration of the node", version)
	}
	return errors.New("xray: the test of the release got no answer from ctrlz-xrayctl: look at `systemctl status ctrlz-xrayctl`, then run this command again")
}

// validConfigID is the form idHex writes: 32 lowercase hex characters.
func validConfigID(id string) bool {
	b, err := hex.DecodeString(id)
	return err == nil && len(b) == 16 && idHex(b) == id
}
