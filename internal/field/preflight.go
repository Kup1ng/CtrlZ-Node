package field

import (
	"fmt"
	"os"
	"path/filepath"
)

// Preflight is what Main checks before a run that can take an hour and needs the
// owner at the marks: the report file can be created where --out says, and the
// report, with the words every report holds, passes the leak check. A directory that
// does not exist, or an Endpoint name whose first label is also a report label
// ("resolver1", "system"), would otherwise cost the whole run (exit 4 or 3 after it).
func (c *Config) Preflight(out string) error {
	// A directory as --out passes the temp file check below and fails only at the
	// final rename, after the whole run.
	if st, err := os.Stat(out); err == nil && st.IsDir() {
		return fmt.Errorf("preflight: --out is a directory")
	}
	tmp, err := os.CreateTemp(filepath.Dir(out), ".ctrlz-field-check-*")
	if err != nil {
		return fmt.Errorf("preflight: %w", err)
	}
	name := tmp.Name()
	tmp.Close()
	os.Remove(name)

	words := []string{c.Line, KindOK, KindTimeout, KindReset, KindRefused, KindEOF, KindTLSAlert, KindCert,
		KindUnreachable, KindQUIC, KindHTTP, KindBadReply, KindOther,
		"claimed", "unclaimed", "primary", "fallback", "both", "none",
		"blocked", "byte_back", "no_connect", "not_redirected", "query_failed", "held_ok", "loopback", "metadata",
		string(PlainUDP), string(PlainTCP), string(DoT), string(DoH), string(DoQ), string(DoH3),
		"before", "dropped", "restored", "system", "resolver", "reconnect", "held"}
	words = append(words, AllParts()...)
	paths, _ := c.ttlPaths()
	for _, p := range paths {
		words = append(words, p.name, "resolve-"+p.name)
	}
	for _, e := range c.Exits {
		words = append(words, e.Label, e.Kind)
	}
	rep := &Report{Tool: "ctrlz-field", Version: toolVersion, Line: c.Line, Parts: AllParts(), Notes: words}
	if _, err := rep.Marshal(c.Secrets()); err != nil {
		return err
	}
	return nil
}
