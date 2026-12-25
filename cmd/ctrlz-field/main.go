// Command ctrlz-field is the field tool of p4b-proxy 15.8: one static binary that the
// owner runs on a laptop on each operator line. It measures a test Endpoint (SNI by
// five ways of asking, injection, reach, TTL and failover, a blocked PROXY_IP, the
// exits) and writes one JSON report with none of the Endpoint addresses, names or
// paths in it. It does no SSH: it prints marks, and we act on the node at them.
package main

import (
	"os"

	"github.com/Kup1ng/CtrlZ-Node/internal/field"
)

func main() { os.Exit(field.Main(os.Args[1:], os.Stdin, os.Stderr)) }
