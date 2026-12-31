//go:build !linux

package spooler

import "io/fs"

const openFlags = 0

func allocated(fs.FileInfo) int64 { return 0 }

func held(fi fs.FileInfo) (int64, uint64) { return fi.Size(), 0 }

func fsRoom(string) (Room, error) { return Room{Free: 1 << 50, Total: 1 << 51}, nil }
