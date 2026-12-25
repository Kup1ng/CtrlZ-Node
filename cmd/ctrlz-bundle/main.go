// Command ctrlz-bundle is the release job's manifest builder (p4-nodes 7.1).
//
//	ctrlz-bundle build --out DIR --version N --min-version N --created T --expires T \
//	    --packaging packaging --node-bin PATH --verify-bin PATH --debs DIR [--tag S]
//
// It writes the bundle directory and <out>.manifest.unsigned.json, and stamps the
// SHA-256 of ctrlz-verify into node.sh. It signs nothing: the owner signs the
// manifest offline (3.3). A build with the ctrlz_lab tag also has `sign-lab`
// for dev and lab runs.
//
//	ctrlz-bundle build-xray --out DIR --version N --min-version N --created T --expires T \
//	    --tag vX.Y.Z --xray-bin PATH --licence PATH --notice PATH
//
// `build-xray` is the same for an Xray bundle (p4b-proxy 7.7: bin/xray of one release, KIND_XRAY,
// the release tag signed). The version is that kind's own number, counted apart from the node's.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Kup1ng/CtrlZ-Node/internal/bundle"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ctrlz-bundle build|build-xray|sign-lab ...")
		return 2
	}
	switch args[0] {
	case "build":
		return build(args[1:])
	case "build-xray":
		return buildXray(args[1:])
	case "sign-lab":
		return signLab(args[1:])
	}
	fmt.Fprintln(os.Stderr, "ctrlz-bundle: unknown command")
	return 2
}

func build(args []string) int {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o bundle.Options
	fs.StringVar(&o.Out, "out", "", "")
	fs.Uint64Var(&o.Version, "version", 0, "")
	fs.Uint64Var(&o.MinVersion, "min-version", 0, "")
	fs.Int64Var(&o.CreatedAt, "created", 0, "")
	fs.Int64Var(&o.ExpiresAt, "expires", 0, "")
	fs.StringVar(&o.Tag, "tag", "", "")
	fs.StringVar(&o.Packaging, "packaging", "", "")
	fs.StringVar(&o.NodeBin, "node-bin", "", "")
	fs.StringVar(&o.VerifyBin, "verify-bin", "", "")
	fs.StringVar(&o.Debs, "debs", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || o.Packaging == "" || o.NodeBin == "" || o.VerifyBin == "" || o.Debs == "" {
		fmt.Fprintln(os.Stderr, "usage: ctrlz-bundle build --out DIR --version N --min-version N --created T --expires T --packaging DIR --node-bin FILE --verify-bin FILE --debs DIR [--tag S]")
		return 2
	}
	m, err := bundle.Build(o)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ctrlz-bundle: %v\n", err)
		return 1
	}
	fmt.Printf("%d files, unsigned manifest %s\n", len(m.Files), bundle.UnsignedPath(o.Out))
	return 0
}

func buildXray(args []string) int {
	fs := flag.NewFlagSet("build-xray", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o bundle.XrayOptions
	fs.StringVar(&o.Out, "out", "", "")
	fs.Uint64Var(&o.Version, "version", 0, "")
	fs.Uint64Var(&o.MinVersion, "min-version", 0, "")
	fs.Int64Var(&o.CreatedAt, "created", 0, "")
	fs.Int64Var(&o.ExpiresAt, "expires", 0, "")
	fs.StringVar(&o.Tag, "tag", "", "")
	fs.StringVar(&o.Xray, "xray-bin", "", "")
	fs.StringVar(&o.Licence, "licence", "", "")
	fs.StringVar(&o.Notice, "notice", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || o.Tag == "" || o.Xray == "" || o.Licence == "" || o.Notice == "" {
		fmt.Fprintln(os.Stderr, "usage: ctrlz-bundle build-xray --out DIR --version N --min-version N --created T --expires T --tag vX.Y.Z --xray-bin FILE --licence FILE --notice FILE")
		return 2
	}
	m, err := bundle.BuildXray(o)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ctrlz-bundle: %v\n", err)
		return 1
	}
	fmt.Printf("%d files, unsigned manifest %s\n", len(m.Files), bundle.UnsignedPath(o.Out))
	return 0
}
