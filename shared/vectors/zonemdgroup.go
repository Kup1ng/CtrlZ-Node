package vectors

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/rootzone"
)

// The zonemd group (p6-ops 11.3): the proof of a root zone (shared/rootzone). A case carries the zone text
// itself, line by line, and the trust anchors as text, so a node's harness feeds the same bytes to the same
// function and a reviewer can read what is being refused. The signed zones are made by
// internal/zonemake from fixed seeds (Ed25519 signs deterministically), so regenerating the file changes
// nothing unless the recipe does.

// ZonemdCase is one case. Op "check" runs rootzone.Check with the options below; op "digest" runs
// rootzone.Digest for the zone of Origin (the RFC 8976 appendix vectors).
type ZonemdCase struct {
	ID         string       `json:"id"`
	Why        string       `json:"why"`
	Op         string       `json:"op"`
	Origin     string       `json:"origin"`
	Zone       []string     `json:"zone"`
	Anchors    []string     `json:"anchors"`
	Now        int64        `json:"now"`
	Dates      bool         `json:"dates"`
	HaveSerial bool         `json:"have_serial"`
	Serial     uint32       `json:"serial"`
	EqualOK    bool         `json:"equal_ok"`
	Expect     ZonemdExpect `json:"expect"`
}

// ZonemdExpect is the verdict: ok with what the proof returns, or a refusal with its code.
type ZonemdExpect struct {
	OK      bool   `json:"ok"`
	Code    string `json:"code"`
	Serial  uint32 `json:"serial"`
	Expires int64  `json:"expires"`
	Records int    `json:"records"`
	Digest  string `json:"digest"`
}

func runZonemdGroup(t *testing.T, g *GroupFile) {
	var cases []ZonemdCase
	if err := decodeStrict(g.Cases, &cases); err != nil {
		t.Fatalf("%s: %v", g.Group, err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			if msg := runZonemdCase(&c); msg != "" {
				t.Errorf("%s: %s\n  case: %s", c.ID, msg, c.Why)
			}
		})
	}
}

func runZonemdCase(c *ZonemdCase) string {
	zone := []byte(strings.Join(c.Zone, "\n") + "\n")
	if c.Op == "digest" {
		serial, d, err := rootzone.Digest(zone, c.Origin)
		if err != nil {
			return err.Error()
		}
		if serial != c.Expect.Serial || d != c.Expect.Digest {
			return "serial " + itoa(int64(serial)) + " digest " + d
		}
		return ""
	}
	anchors, err := rootzone.ParseAnchors([]byte(strings.Join(c.Anchors, "\n") + "\n"))
	if err != nil {
		return "the case's anchors do not parse: " + err.Error()
	}
	o := rootzone.Options{Anchors: anchors, Now: time.Unix(c.Now, 0).UTC(), Dates: c.Dates, HaveSerial: c.HaveSerial, Serial: c.Serial, EqualOK: c.EqualOK}
	res, err := rootzone.Check(zone, o)
	if !c.Expect.OK {
		var re *rootzone.Error
		switch {
		case c.Expect.Code == "":
			return "a refusal case must name its code"
		case err == nil:
			return "accepted, want code " + c.Expect.Code
		case !errors.As(err, &re) || string(re.Code) != c.Expect.Code:
			return "error " + err.Error() + ", want code " + c.Expect.Code
		}
		return ""
	}
	if err != nil {
		return "refused: " + err.Error()
	}
	if res.Serial != c.Expect.Serial || res.Expires.Unix() != c.Expect.Expires || res.Records != c.Expect.Records || res.Digest != c.Expect.Digest {
		return "serial " + itoa(int64(res.Serial)) + " expires " + itoa(res.Expires.Unix()) + " records " + itoa(int64(res.Records)) + " digest " + res.Digest
	}
	// What a node writes to disk must itself prove to the same digest, or Unbound would read a zone nobody checked.
	o.HaveSerial = false
	again, err := rootzone.Check(res.Canonical, o)
	if err != nil {
		return "the canonical text is refused: " + err.Error()
	}
	if again.Digest != res.Digest || string(again.Canonical) != string(res.Canonical) {
		return "the canonical text is not a fixed point"
	}
	return ""
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
