package store

import policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

func PeekMemberAt(dir string) *policyv1.PairTable { return (&Root{dir: dir}).PeekMember() }
