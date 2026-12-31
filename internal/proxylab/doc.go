// Package proxylab is the lab of p4b-proxy 15.6 and 15.7: the load, the attacks and the faults
// against the real agent, proxy, dns, ctrlz-block and the pinned Xray, running in their packaged
// units on a throwaway host. Its part uids is 15.2 and the G7 cases of 15.4 on the same node: what
// each account can reach with the table the agent applied, and what an Xray process is and can open.
//
// The harness is all in the package's test files, behind the build tags linux and ctrlz_xraylab,
// so that no build of the node holds any of it and the repository's scans of node code do not read
// it. Only list_test.go, frag_test.go and shape_test.go run everywhere. scripts/proxy-lab.sh runs
// the lab: it installs a node on the host and takes it away again, and must never run on a host
// that is a node. A case prints one line, "PROXYLOAD part=<part> case=<name> verdict=<pass|fail> key=value ...", and the script
// judges those lines.
package proxylab
