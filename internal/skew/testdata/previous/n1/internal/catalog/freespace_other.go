//go:build !linux

package catalog

import "math"

func FreeBytes(string) (uint64, error) { return math.MaxUint64, nil }
