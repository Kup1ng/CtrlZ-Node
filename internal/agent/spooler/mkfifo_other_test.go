//go:build !linux

package spooler

import "errors"

func mkfifo(string) error { return errors.New("no FIFO here") }
