package field

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"
)

// Exit codes of ctrlz-field.
const (
	ExitOK    = 0
	ExitUsage = 2
	ExitLeak  = 3
	ExitWrite = 4
)

// Main is the command. Progress and marks go to stderr, which the owner reads and
// reads out to us at each mark.
func Main(args []string, stdin io.Reader, stderr io.Writer) int {
	c, err := ParseArgs(args, stdin, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stderr, Usage)
			return ExitOK
		}
		fmt.Fprintf(stderr, "ctrlz-field: %v\n\n%s", err, Usage)
		return ExitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	rep := Run(ctx, c)
	data, err := rep.Marshal(c.Secrets())
	if err != nil {
		fmt.Fprintf(stderr, "ctrlz-field: %v\n", err)
		return ExitLeak
	}
	out := c.Out
	if out == "" {
		out = DefaultOut(time.Now())
	}
	if err := WriteFile(out, data); err != nil {
		fmt.Fprintln(stderr, "ctrlz-field: the report file could not be written")
		return ExitWrite
	}
	fmt.Fprintf(stderr, "report written: %s\n", out)
	return ExitOK
}
