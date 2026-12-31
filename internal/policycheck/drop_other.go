//go:build !unix

package policycheck

// dropTo does nothing where there is no root to leave: the node runs on Linux only.
func dropTo(string) error { return nil }
