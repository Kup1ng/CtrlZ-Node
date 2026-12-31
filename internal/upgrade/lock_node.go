package upgrade

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// errNodeBusy is the refusal when another run that changes the node bundle holds the lock.
var errNodeBusy = errors.New("another upgrade or rollback of the node bundle is running; wait for it to finish")

// lockNode serialises the three root runs that install or take back the node bundle: the upgrade unit,
// `ctrlz-node upgrade` and `ctrlz-node rollback`. Two at once would share the staging area and the
// kept copies, and a rollback could take the build back from under an install. The unit waits for the
// lock (an operator's run is short and the agent will ask again anyway), a command by hand refuses at
// once so the operator is told instead of left looking at a silent terminal. The kernel drops the
// lock with the process, so a crash leaves none behind.
func (e Env) lockNode(ctx context.Context, wait bool) (func(), error) {
	if e.LockFile == "" {
		return func() {}, nil
	}
	if err := os.MkdirAll(filepath.Dir(e.LockFile), 0o710); err != nil {
		return nil, err
	}
	for {
		unlock, err := lockUpgrade(e.LockFile)
		if err == nil {
			return unlock, nil
		}
		if !errors.Is(err, errUpgradeRunning) {
			return nil, err
		}
		if !wait {
			return nil, errNodeBusy
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}
