package sysx

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"
)

const childBytes = "CTRLZ_SYSX_CHILD_BYTES"

// TestMain is also the command of the test below: started with childBytes it writes that many
// bytes to stdout and ends, so the real runner is judged on a real process on every platform.
func TestMain(m *testing.M) {
	if n, err := strconv.Atoi(os.Getenv(childBytes)); err == nil {
		chunk := make([]byte, 64<<10)
		for n > 0 {
			w, err := os.Stdout.Write(chunk[:min(n, len(chunk))])
			if err != nil {
				os.Exit(1)
			}
			n -= w
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// A command's output is bounded at MaxOutput, and one call may ask for more. Mutations caught:
// a bound of the call that is ignored (the long read fails), one that is taken as no bound at
// all, and Run no longer refusing what is over MaxOutput.
func TestOneCallMayTakeALargerOutput(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const size = 3 << 20
	t.Setenv(childBytes, strconv.Itoa(size))
	ctx := context.Background()

	out, err := ExecRunner{}.Run(ctx, nil, exe)
	if !errors.Is(err, ErrOutputTooLong) || len(out) != MaxOutput {
		t.Errorf("Run: %d bytes, %v; want %d and ErrOutputTooLong", len(out), err, MaxOutput)
	}
	out, err = RunLimit(ctx, ExecRunner{}, 32<<20, nil, exe)
	if err != nil || len(out) != size {
		t.Errorf("RunLimit 32 MiB: %d bytes, %v; want %d", len(out), err, size)
	}
	out, err = RunLimit(ctx, ExecRunner{}, 2<<20, nil, exe)
	if !errors.Is(err, ErrOutputTooLong) || len(out) != 2<<20 {
		t.Errorf("RunLimit 2 MiB: %d bytes, %v; want the bound and ErrOutputTooLong", len(out), err)
	}
}
