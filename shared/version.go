// Package ctrlzshared holds the version of the shared contract a binary was built with.
package ctrlzshared

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var version string

// ContractVersion is the version of the shared module in this build, read from the VERSION file the module
// carries. A node that was not stamped with a release version reports it, but only once its own tree holds the feature
// the number stands for (the node's freeListenerBuilt): the free-DNS gate (wire.MinFreeIPNodeVersion) compares the string
// the node reports, and a tree that only synced this module has not got the free listener (S-r2-3). A release stamps a
// higher number of its own with -X main.version.
func ContractVersion() string { return strings.TrimSpace(version) }
