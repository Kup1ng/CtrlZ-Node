package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/bundle"
	"github.com/Kup1ng/CtrlZ-Node/internal/policycheck"
)

// The policy check before an install (p7-admin-ops 10.3). A build that refuses a part of the
// node's policy that the installed one reads would cut every Endpoint bound to it, and the
// watch that follows an install looks at units and the SOA, not at that. So the staged build
// is asked first, while the old one still serves.

// errPolicy refuses an install. It names nothing: a profile hash and an Endpoint id are not
// for the terminal or the result file.
var errPolicy = errors.New("the new build cannot read a part of this node's policy that the installed one reads; nothing was installed")

// policyCheckLimit is how long one build gets to read the image.
const policyCheckLimit = 2 * time.Minute

// maxPolicyOutput bounds what is kept of a check's lines, and maxPolicyErrors what is passed
// on of what it says.
const (
	maxPolicyOutput = 8 << 20
	maxPolicyErrors = 4 << 10
)

// checkPolicy asks the staged build and, when it refuses something, the installed one. Only a
// line that the new build alone prints refuses the install. A check that cannot run does not:
// a node with a broken check must still take a security release.
//
// Each run reads whatever image is current when it starts, and the agent goes on applying
// entries meanwhile. So the new build is asked once more after the installed one: a line
// counts only when it was there before and after, else the installed build may simply have
// read an image the thing had already left.
func (e Env) checkPolicy(ctx context.Context, stage string) error {
	if e.CheckPolicy == "" {
		return nil
	}
	bin := filepath.Join(stage, filepath.FromSlash(bundle.NodeBinary))
	var refused []string
	err := os.Chmod(bin, 0o700)
	if err == nil {
		refused, err = e.policyLines(ctx, bin)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		fmt.Fprintln(e.Stderr, "the new build could not check the policy of this node; the install goes on")
		return nil
	}
	if len(refused) == 0 {
		return nil
	}
	old, err := e.policyLines(ctx, e.CheckPolicy)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		fmt.Fprintln(e.Stderr, "the installed build could not check the policy of this node; the install goes on")
		return nil
	}
	known := make(map[string]bool, len(old))
	for _, l := range old {
		known[l] = true
	}
	worse := map[string]bool{}
	for _, l := range refused {
		if !known[l] {
			worse[l] = true
		}
	}
	if len(worse) == 0 {
		return nil
	}
	again, err := e.policyLines(ctx, bin)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		// Two checks ran and disagreed; the third that would have excused the difference did not.
		return errPolicy
	}
	for _, l := range again {
		if worse[l] {
			return errPolicy
		}
	}
	return nil
}

// policyLines runs `check-policy` of a build and returns what it refuses. err is a check
// that judged nothing.
func (e Env) policyLines(ctx context.Context, bin string) ([]string, error) {
	ctx, cancel := context.WithTimeout(readOnly(ctx), policyCheckLimit)
	defer cancel()
	out, said := &capped{left: maxPolicyOutput}, &capped{left: maxPolicyErrors}
	err := e.Runner.Run(ctx, out, said, bin, "check-policy")
	// The child runs as the agent's user, which can make it write what it likes, and this goes
	// to root's terminal: only printable ASCII gets there.
	if said.kept.Len() > 0 {
		_, _ = e.Stderr.Write(printable(said.kept.Bytes()))
	}
	var x interface{ ExitCode() int }
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case err == nil:
		return nil, nil
	case errors.As(err, &x) && x.ExitCode() == policycheck.ExitRefused:
		var lines []string
		for _, l := range strings.Split(out.kept.String(), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				lines = append(lines, l)
			}
		}
		if len(lines) > 0 {
			return lines, nil
		}
		return nil, errors.New("a refusal that names nothing")
	}
	return nil, err
}

// printable replaces every byte that is neither printable ASCII nor a newline.
func printable(b []byte) []byte {
	out := bytes.Clone(b)
	for i, c := range out {
		if c != '\n' && (c < 0x20 || c > 0x7e) {
			out[i] = '?'
		}
	}
	return out
}

// capped keeps the first bytes written to it and takes the rest without keeping it, so that
// a command that prints without end neither fills memory nor fails on a short write. The
// buffer is a field: an embedded one would promote ReadFrom, which io.Copy (and so os/exec)
// calls instead of Write, past the cap.
type capped struct {
	kept bytes.Buffer
	left int
}

func (c *capped) Write(p []byte) (int, error) {
	n := min(len(p), c.left)
	c.left -= n
	c.kept.Write(p[:n])
	return len(p), nil
}
