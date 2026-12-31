// Package policycheck is `ctrlz-node check-policy`: it says whether this build can read the
// policy the node serves. The upgrade asks a staged build before it installs it
// (p7-admin-ops 10.3), so the command changes nothing and reads only what dns reads.
package policycheck

import (
	"fmt"
	"io"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns"
	"github.com/Kup1ng/CtrlZ-Node/internal/policy"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
)

// The exit codes. ExitRefused is the only one that says something about the build; ExitNoCheck
// says nothing was judged.
const (
	ExitGood    = 0
	ExitNoCheck = 1
	ExitRefused = 3
)

// DefaultImageDir is where the node keeps its images.
const DefaultImageDir = "/var/lib/ctrlz/image"

// cached is how many profiles are held while the Endpoints are compiled one at a time.
const cached = 64

// Run checks the current image under imageDir and prints one line per thing it refuses. It
// leaves root before it opens a file: the files are the agent's, and a build that is not
// installed yet must not read them as root.
func Run(imageDir string, stdout, stderr io.Writer) int {
	return run(imageDir, dropTo, stdout, stderr)
}

// run is Run with the step that leaves root given by the caller. The errors are printed
// quoted: they can hold text the agent chose (the target of its "current" link ends up in an
// error of the image), and this output reaches root's terminal.
func run(imageDir string, drop func(dir string) error, stdout, stderr io.Writer) int {
	if err := drop(imageDir); err != nil {
		fmt.Fprintf(stderr, "ctrlz-node check-policy: %q\n", err.Error())
		return ExitNoCheck
	}
	img, err := image.OpenCurrent(imageDir)
	if err != nil {
		fmt.Fprintf(stderr, "ctrlz-node check-policy: the current image does not open: %q\n", err.Error())
		return ExitNoCheck
	}
	refused := dns.CheckImage(img, policy.NewProfiles(cached))
	for _, l := range refused {
		fmt.Fprintln(stdout, l)
	}
	if len(refused) > 0 {
		return ExitRefused
	}
	return ExitGood
}
