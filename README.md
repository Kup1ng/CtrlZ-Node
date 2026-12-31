# Ctrl Z Node

The DNS node of Ctrl Z (`github.com/Kup1ng/CtrlZ-Node`). One binary, three
systemd services:

| Role | Command | Job |
|---|---|---|
| `dns` | `ctrlz-node dns` | UDP/TCP 53, DoT, DoH and DoQ on `DNS_IP`; the query pipeline |
| `proxy` | `ctrlz-node proxy` | ports 80 and 443 on `PROXY_IP`; Grant check, splice to Xray |
| `agent` | `ctrlz-node agent` | the mTLS link to the panel hub; applies config entries; manages Xray, Unbound, certificates, updates |

Xray and Unbound run as separate services. The node answers from its own disk,
so it keeps serving when the panel is down.

**Status: stubs.** The layout compiles and the shared module is wired in; no
role does real work yet (phase P4). Running a role prints `not implemented yet`
and exits with code 3.

## Layout

```text
cmd/ctrlz-node/      the one binary and its role switch
internal/config/     local, pre-panel configuration
internal/dns/        sockets and the query pipeline (glue around shared code)
internal/proxy/      80/443 front end
internal/agent/      hub link and apply loop (uses shared quarantine.Apply)
internal/policy/     hot-path glue around the shared evaluator; runs the golden vectors
internal/store/      persistence of the config log, blobs, tables, quarantine
internal/cache/      true-answer cache
internal/resolve/    Unbound and upstream routing (uses shared route)
internal/grant/      the Grant table
internal/telemetry/  logs, counters, activity heartbeat
internal/xray/       Xray process management
internal/certs/      mTLS and serving certificates
shared/              identical copy of "Ctrl Z Panel/shared"
scripts/             shared-sync, shared-verify, ci (thin wrappers, .sh and .ps1)
```

`packaging/` and `deploy/` from the plan are added when there is something to
put in them.

## The shared module

`shared/` is the same Go module as in the Panel repository, imported as
`github.com/Kup1ng/CtrlZ-Shared` through
`replace github.com/Kup1ng/CtrlZ-Shared => ./shared` in `go.mod`. **Do not edit
it here.** `Ctrl Z Panel/shared` is canonical: change it there, then

```text
scripts/shared-sync.sh        (or .ps1)     # pulls the Panel copy in
scripts/shared-verify.sh      (or .ps1)     # both copies must have the same tree hash
```

`shared` is a nested module, so `go test ./...` here does not run its tests;
`scripts/ci.sh` runs both, after verifying the copy.

`internal/policy` runs every shared golden vector (`TestGoldenVectors`). Today
that uses the shared reference harness; in P4 it is replaced by a harness over
the real glue, on the same files, so a node that drifts from the shared
evaluator fails there.

## Before the first commit

```sh
git config core.hooksPath .githooks
```

Every commit then passes a `gitleaks` scan of what is staged. `scripts/ci.sh` scans the whole history and runs `govulncheck`. Install both with `go install`: `github.com/zricethezav/gitleaks/v8@latest` and `golang.org/x/vuln/cmd/govulncheck@latest`. A missing tool fails the run, because it must not read as a clean result.

## Build

```text
go build ./...
go vet ./...
go test ./...
go run ./cmd/ctrlz-node version
```

Go 1.27.5. A release stamps the version with
`-ldflags "-X main.version=<version>"`, which must not be below the version of its shared module. A build with no stamp reports "dev" until the tree holds the free listener (`freeListenerBuilt` in `cmd/ctrlz-node/main.go`), and the shared contract version after it, so the free-DNS gate of the hub (shared contract 5.2b) passes only for a node that can serve the free listener.

## Three addresses (D82, shared contract 5.2b)

A node has `DNS_IP`, `PROXY_IP` and an optional `FREE_IP`. `FREE_IP` has Plain UDP and
TCP port 53 and nothing else, opened and closed from `NodeConfig.free_bind_ip` with no
restart; a query to it is never identified (no claim, Revocation or Endpoint record is read)
and goes to the free path. A query to `DNS_IP` from a source no claim covers is REFUSED, or
dropped when the source is the `dns_ip` or `free_ip` of a node. `FREE_IP` and `DNS_IP` are
told apart by the socket a packet arrives on.

The role check: `role.verify.<zone>` answers a TXT of `dns <address>` or `free <address>`
over TCP on Plain DNS, held or not (over UDP the name gets an empty TC reply with no
cookie, never larger than the query, so test it with `dig +tcp`). While the node is held (the hub's `RoleHold`, and the node's own
hold when a `NodeConfig` changes one of the four role addresses) both Plain listeners answer
only that TXT and REFUSED. The hold is kept in `config/role-hold` with the digest of the
addresses it was decided for. The old proof query (`ProofObservation`, `proof_key`) is gone.
