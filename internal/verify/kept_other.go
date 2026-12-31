//go:build !unix

package verify

import "errors"

// The node runs on Linux only; a development host cannot say who owns a file.
func keptOwnership(string, uint32) error {
	return errors.New("ownership cannot be checked on this host")
}
