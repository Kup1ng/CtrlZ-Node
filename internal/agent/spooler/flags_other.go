//go:build !linux

package spooler

const openFlags = 0

func fsSize(string) (free, total uint64, err error) { return 1 << 50, 1 << 51, nil }
