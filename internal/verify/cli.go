package verify

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/labroot"
)

// ExitAddr is an address argument that the agent would refuse.
const ExitAddr = 14

const usage = `usage: ctrlz-verify list  --root FILE --manifest FILE [--installed N] [--above] [--version N] [--kind node|xray|unbound|os_debs] [--tag vX.Y.Z]
       ctrlz-verify sizes --root FILE --manifest FILE [--installed N] [--above] [--version N] [--kind node|xray|unbound|os_debs] [--tag vX.Y.Z]
       ctrlz-verify check --root FILE --manifest FILE --dir DIR [--installed N] [--above] [--version N] [--kind node|xray|unbound|os_debs] [--tag vX.Y.Z]
       ctrlz-verify addr ADDRESS...
       ctrlz-verify root  --root FILE --chain DIR
       ctrlz-verify kept  --dir DIR --version N

list prints the file paths of a manifest that verifies, sizes the signed size and
path of each ("SIZE PATH"). check also checks every file of DIR against it.
addr exits 0 when every argument is an address agent.conf can hold.
root moves the root-owned root.json forward through the envelopes of DIR (the
agent's keys/roots, files <version>.json) and prints the version held afterwards;
an envelope that is refused stops the walk, and what was applied before it stays.
kept checks a root-owned kept copy of an installed node bundle before a rollback installs from it:
that only root owns and may write it, and that its files match its own manifest. It checks no
signature, expiry or floor, which passed when the copy was made.
Exit codes: 0 ok, 2 usage, 10 root, 11 manifest,
12 freshness or version, 13 files, 14 address, 15 root chain, 16 kept copy.`

// Main is the command: ctrlz-verify <list|check> flags. It returns the exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	return mainWith(args, stdout, stderr, labroot.Check)
}

// mainWith is Main with the deny list of the root chain given, so a test can name the keys of
// a vector root. Only Main calls it in the program.
func mainWith(args []string, stdout, stderr io.Writer, deny func(*signv1.Root) error) int {
	if len(args) > 0 && args[0] == "addr" {
		return addrMain(args[1:], stderr)
	}
	if len(args) > 0 && args[0] == "kept" {
		return keptMain(args[1:], stderr)
	}
	if len(args) > 0 && args[0] == "root" {
		return rootMain(args[1:], stdout, stderr, deny)
	}
	if len(args) == 0 || (args[0] != "list" && args[0] != "sizes" && args[0] != "check") {
		fmt.Fprintln(stderr, usage)
		return ExitUsage
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o Options
	var dir string
	fs.StringVar(&o.RootPath, "root", "", "")
	fs.StringVar(&o.ManifestPath, "manifest", "", "")
	fs.StringVar(&dir, "dir", "", "")
	fs.Uint64Var(&o.Installed, "installed", 0, "")
	fs.BoolVar(&o.Above, "above", false, "")
	fs.Uint64Var(&o.WantVersion, "version", 0, "")
	var kind string
	fs.StringVar(&kind, "kind", "node", "")
	fs.StringVar(&o.Tag, "tag", "", "")
	// A clock override would defeat the expiry check for anything that can choose the
	// arguments, so a release build does not have the flag at all (labroot.Lab is a
	// constant: the branch is gone from it). Tests set Options.Now directly.
	if labroot.Lab {
		fs.Int64Var(&o.Now, "now", 0, "")
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || o.RootPath == "" || o.ManifestPath == "" || (args[0] == "check" && dir == "") {
		fmt.Fprintln(stderr, usage)
		return ExitUsage
	}
	switch kind {
	case "node":
		o.Kind = signv1.Kind_KIND_NODE
	case "xray":
		o.Kind = signv1.Kind_KIND_XRAY
	case "unbound":
		o.Kind = signv1.Kind_KIND_UNBOUND
	case "os_debs":
		o.Kind = signv1.Kind_KIND_OS_DEBS
	default:
		fmt.Fprintln(stderr, usage)
		return ExitUsage
	}
	m, err := Manifest(o)
	if err == nil && args[0] == "check" {
		err = Dir(m, dir)
	}
	if err != nil {
		var f *Failure
		if errors.As(err, &f) {
			fmt.Fprintf(stderr, "ctrlz-verify: %s\n", f.Error())
			return f.Code
		}
		fmt.Fprintln(stderr, "ctrlz-verify: check failed")
		return ExitManifest
	}
	switch args[0] {
	case "list":
		for _, p := range List(m) {
			fmt.Fprintln(stdout, p)
		}
	case "sizes":
		for _, l := range Sizes(m) {
			fmt.Fprintf(stdout, "%d %s\n", l.Size, l.Path)
		}
	}
	return ExitOK
}

// addrMain checks the addresses node.sh and apply.sh are about to write into
// agent.conf. Their shell test looks at characters only, so "10.0.0.256", "1.2.3" and
// "0.0.0.0" pass it, the install reports success and the agent then refuses its own
// configuration on every start (p4n-W5c-r6-3). The rule is the agent's (conf.Read):
// it parses, and is neither unspecified nor multicast. A zone is refused too: the
// file has no use for one and the shell test never lets a "%" through. The message
// names no value, so a mistyped token pasted in the wrong place is not echoed.
func addrMain(args []string, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return ExitUsage
	}
	for _, s := range args {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
			fmt.Fprintln(stderr, "ctrlz-verify: an address is not one the node can run with")
			return ExitAddr
		}
	}
	return ExitOK
}

// rootMain is `ctrlz-verify root`. The version held at the end goes to stdout also when the
// chain was refused part of the way, because the root moved as far as it was good; the error
// names only the failed step (Failure.Error), as every other check does.
func rootMain(args []string, stdout, stderr io.Writer, deny func(*signv1.Root) error) int {
	fs := flag.NewFlagSet("root", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o RootOptions
	fs.StringVar(&o.RootPath, "root", "", "")
	fs.StringVar(&o.ChainDir, "chain", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || o.RootPath == "" || o.ChainDir == "" {
		fmt.Fprintln(stderr, usage)
		return ExitUsage
	}
	o.Deny = deny
	v, err := AdvanceRoot(o)
	if v != 0 {
		fmt.Fprintf(stdout, "%d\n", v)
	}
	if err != nil {
		var f *Failure
		if errors.As(err, &f) {
			fmt.Fprintf(stderr, "ctrlz-verify: %s\n", f.Error())
			return f.Code
		}
		fmt.Fprintln(stderr, "ctrlz-verify: check failed")
		return ExitChain
	}
	return ExitOK
}

// keptMain is `ctrlz-verify kept`. It prints nothing on success: the caller reads the exit code.
func keptMain(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("kept", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o KeptOptions
	fs.StringVar(&o.Dir, "dir", "", "")
	fs.Uint64Var(&o.Version, "version", 0, "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || o.Dir == "" || o.Version == 0 {
		fmt.Fprintln(stderr, usage)
		return ExitUsage
	}
	if _, err := Kept(o); err != nil {
		var f *Failure
		if errors.As(err, &f) {
			fmt.Fprintf(stderr, "ctrlz-verify: %s\n", f.Error())
			return f.Code
		}
		fmt.Fprintln(stderr, "ctrlz-verify: check failed")
		return ExitKept
	}
	return ExitOK
}
