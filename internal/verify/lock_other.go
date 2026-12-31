//go:build !unix

package verify

// The node runs on Linux only; a development host has no flock and runs one command at a time.
func lockRoot(string) (func(), error) { return func() {}, nil }
