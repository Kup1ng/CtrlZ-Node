// Package skew is the Node half of the version skew test (p7-admin-ops 13.5, row T-354): what a
// node of the release before this one (N-1) left on its disk, as N-1's own code wrote it, and N-1's
// own readers of that disk.
//
// The record is testdata/previous, made by the recorder in record_test.go from a commit of this
// repository. Nothing at test time needs git history: the state files are in one record file and the
// source of N-1's readers is beside it, so a test builds the reader that an upgrade rolled back to
// would use.
//
// The files that are not tests are also copied into the checkout of N-1 that the recorder makes, so
// that both releases ask the same questions in the same way. They may therefore use only what both
// releases have: a field or a function that this release added does not belong here.
package skew
