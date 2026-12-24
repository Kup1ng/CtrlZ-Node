//go:build !unix

package upgrade

// The node runs on Linux only; there is nothing to sweep on a development host.
func (Env) sweepStaleStages() {}
