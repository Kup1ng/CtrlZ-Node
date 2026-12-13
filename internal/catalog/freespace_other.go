//go:build !linux

package catalog

import "math"

// FreeBytes on a development host: there is no limit to judge by, and only tests run there.
func FreeBytes(string) (uint64, error) { return math.MaxUint64, nil }
