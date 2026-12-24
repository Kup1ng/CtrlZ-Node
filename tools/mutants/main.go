// Command mutants applies every mutant of mutants.yaml in a scratch copy of the tree
// and fails when a test that should notice it does not. See internal/mutant.
//
//	go run ./tools/mutants              all mutants
//	go run ./tools/mutants -j 2         two at a time
//	go run ./tools/mutants -only id,id  some mutants
//	go run ./tools/mutants -diff        show each applied edit
//	go run ./tools/mutants -list        print the ids and run nothing
//
// It follows tools/mutants/main.go of CtrlZ-Panel. Its two result lines ("mutant ID
// STATUS" and "mutants: N killed, N skipped, N total") are read by the shardrun of CI,
// which is the same file in both repositories.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/mutant"
)

func main() {
	only := flag.String("only", "", "comma separated mutant ids")
	diff := flag.Bool("diff", false, "print each applied edit")
	list := flag.Bool("list", false, "print the mutant ids and run nothing")
	timeout := flag.Duration("timeout", 10*time.Minute, "go test timeout of each package run")
	jobs := flag.Int("j", 1, "mutants to run at once, each in its own copy of the tree")
	file := flag.String("file", "mutants.yaml", "registry")
	flag.Parse()

	root, err := os.Getwd()
	if err != nil {
		fail(err)
	}
	reg, err := mutant.Load(filepath.Join(root, *file))
	if err != nil {
		fail(err)
	}
	if *list {
		for _, m := range reg.Mutants {
			fmt.Println(m.ID)
		}
		return
	}
	opt := mutant.Options{Root: root, Timeout: *timeout, Jobs: *jobs, Log: os.Stdout, ShowDiff: *diff}
	if *only != "" {
		opt.Only = strings.Split(*only, ",")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	results, err := mutant.Run(ctx, reg, opt)
	killed, skipped := 0, 0
	for _, r := range results {
		switch r.Status {
		case mutant.Killed:
			killed++
		case mutant.Skipped:
			skipped++
		}
	}
	fmt.Printf("mutants: %d killed, %d skipped, %d total\n", killed, skipped, len(results))
	if err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
