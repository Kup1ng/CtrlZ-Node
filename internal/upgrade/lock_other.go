//go:build !unix

package upgrade

import "errors"

// errUpgradeRunning mirrors lock_unix.go; the node runs on Linux only and this keeps the package
// building on a development host.
var errUpgradeRunning = errors.New("another upgrade of these packages is running on this node")

func lockUpgrade(string) (func(), error) { return func() {}, nil }

func dpkgBusy(string) (bool, error) { return false, nil }
