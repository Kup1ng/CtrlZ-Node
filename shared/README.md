# CtrlZ-Shared

The code that must be the same in the panel and in every node: names and
hashing, the resolver grammar, rule tokens, the compiled profile format, the
evaluator, the system-names table, the protobuf messages, and the golden vectors
that pin all of it.

Module: `github.com/Kup1ng/CtrlZ-Shared` (Go 1.27.5). The specification is
`docs/specs/shared-contract.md` in the workspace; `Plan.md` wins if they differ.

## Two copies, one direction

`Ctrl Z Panel/shared` is canonical. `Ctrl Z Node/shared` is an identical copy.
Change code **here, in the Panel copy**, then sync. An edit made in the Node
copy is refused by `sync` and shows up as a `verify` failure across the two
copies.

```text
go -C shared run ./cmd/sharedtool sync --from "Ctrl Z Panel/shared" --to "Ctrl Z Node/shared"
go -C shared run ./cmd/sharedtool verify "Ctrl Z Panel/shared" "Ctrl Z Node/shared"
```

`scripts/shared-sync` and `scripts/shared-verify` (`.sh` and `.ps1`) in each
repository are thin wrappers with no logic. `CHECKSUMS` lists every file as
`<sha256>  <path>`; the SHA-256 of that file is the tree hash two copies must
share. Bytes are compared exactly: a carriage return in a text file, a symlink,
or two paths that differ only by case is an error.

## Layout

| Package | What it is |
|---|---|
| `names` | Canonical wire names, label offsets, SipHash-2-4, suffix walk, user input (IDNA) |
| `identity` | Host and DoH path grammar (`ParseHost`, `HostZone`: the longest zone of a name, never the first), tokens, slug, identity hashes, proof code |
| `rules` | Rule token grammar, `rule_key`, Upload Folder merge |
| `blob` | CZPB profile blob: builder, `Open` with every bounds check, reader |
| `gtable` | CZGT global tables for filters, services, categories and the never-proxied list (kind 4); `Builder`, and `WriteKeys` and `WriteCategories`, which stream the same bytes from hashed keys |
| `noredirect` | The one definition of a never-proxied name (D42): `List`, `NameIn`, `Entries` (rows) and `FromTable` (a kind 4 table) |
| `policy` | The evaluator: `SelectStack`, `Pre`, `Post`, `PostDefault` (the answer of every path with no policy), `Decide`, merge, synthesis; `Env.NeverProxied` turns a Redirect for an Iranian name into Bypass (D42); `CatalogSet` is what a node swaps as one pointer, and its `NeverProxied` answers true when it has no list |
| `schedule` | Weekly grid, offset transitions |
| `sysnames` | System-names table; `Entry.Wildcard` says a row matched a name it does not list itself |
| `locations` | Allowed and effective location sets, Auto and Random helpers |
| `netclass` | Address classes for Rebind and the Sanity Gate, and the lab-build constant `AllowPrivatePairAddrs` (two files behind the `ctrlz_lab` tag) |
| `zone` | Endpoint hostname target and name servers, `Build`, the failover decision table as data (`Rows`, `Inputs`), the evaluator that runs it (`Unmet` and `TimerDue` say what keeps a node out of F3, for the admin page), the probe state machine, the flap, drain and `PeerDown` rules (contract 8a) |
| `route` | Hybrid resolver rule schema and matcher |
| `reason` | Failure codes shared by every decoder |
| `ctrlzshared` (module root) | The contract version a binary was built with (`ContractVersion`, from `VERSION`) |
| `wire` | Protobuf validators (pair table, push, peer view, free counters, activity, and from P5 the log batch and row, the counters batch and its rows, the Ack, the Domain Test messages), `ParseDecisionRef` and `FormatDecisionRef`, `LogRowCost`, `ZoneInput`, entry hash chain, `DecodeEntry` |
| `spool` | The sealed spool file (P5): `Sealer` and `Opener` seal and open a `LogBatch` or a `CountersBatch` with HPKE and zstd; the opener walks the plaintext before it decodes a row and yields one row at a time |
| `quarantine` | The apply transaction: a bad blob is set aside, the stream goes on |
| `appleprofile` | Apple DNS profile: request validation, the stored params and their canonical JSON, the stable PayloadIdentifier and UUIDs (the builder is the panel's `internal/mobileconfig`) |
| `xrayschema` | The allow-list of Xray configuration per release (outbounds only): a short closed list of keys with closed kinds, every other key unknown (accept_unknown), strict parse, folded keys, always-rejected keys, normal form, chain checks; `For(tag)`, `Newest()` (P4b 7.2) |
| `sharelink` | Share links (vless, vmess, trojan, ss, hysteria2) and pasted Xray configurations to candidate fragments (P4b 7.3); the corpus is in `fixtures/sharelink` |
| `manifest` | Signature check before parsing, bundle path checks, the bundle file (`ReadArchive` and `WriteArchive`, one USTAR archive, p6-ops 4.3), the future rule of `CheckManifestFresh` (`ErrFuture`, `VersionNumber`) and the closed file lists of a node (`CheckNodeFiles`) |
| `rootzone` | The proof of a root zone copy (p6-ops 8.1 to 8.3, O8a): `Check` (size and record caps, no `# CtrlZ-Shared

The code that must be the same in the panel and in every node: names and
hashing, the resolver grammar, rule tokens, the compiled profile format, the
evaluator, the system-names table, the protobuf messages, and the golden vectors
that pin all of it.

Module: `github.com/Kup1ng/CtrlZ-Shared` (Go 1.27.5). The specification is
`docs/specs/shared-contract.md` in the workspace; `Plan.md` wins if they differ.

## Two copies, one direction

`Ctrl Z Panel/shared` is canonical. `Ctrl Z Node/shared` is an identical copy.
Change code **here, in the Panel copy**, then sync. An edit made in the Node
copy is refused by `sync` and shows up as a `verify` failure across the two
copies.

```text
go -C shared run ./cmd/sharedtool sync --from "Ctrl Z Panel/shared" --to "Ctrl Z Node/shared"
go -C shared run ./cmd/sharedtool verify "Ctrl Z Panel/shared" "Ctrl Z Node/shared"
```

`scripts/shared-sync` and `scripts/shared-verify` (`.sh` and `.ps1`) in each
repository are thin wrappers with no logic. `CHECKSUMS` lists every file as
`<sha256>  <path>`; the SHA-256 of that file is the tree hash two copies must
share. Bytes are compared exactly: a carriage return in a text file, a symlink,
or two paths that differ only by case is an error.

## Layout

| Package | What it is |
|---|---|
| `names` | Canonical wire names, label offsets, SipHash-2-4, suffix walk, user input (IDNA) |
| `identity` | Host and DoH path grammar (`ParseHost`, `HostZone`: the longest zone of a name, never the first), tokens, slug, identity hashes, proof code |
| `rules` | Rule token grammar, `rule_key`, Upload Folder merge |
| `blob` | CZPB profile blob: builder, `Open` with every bounds check, reader |
| `gtable` | CZGT global tables for filters, services, categories and the never-proxied list (kind 4); `Builder`, and `WriteKeys` and `WriteCategories`, which stream the same bytes from hashed keys |
| `noredirect` | The one definition of a never-proxied name (D42): `List`, `NameIn`, `Entries` (rows) and `FromTable` (a kind 4 table) |
| `policy` | The evaluator: `SelectStack`, `Pre`, `Post`, `PostDefault` (the answer of every path with no policy), `Decide`, merge, synthesis; `Env.NeverProxied` turns a Redirect for an Iranian name into Bypass (D42); `CatalogSet` is what a node swaps as one pointer, and its `NeverProxied` answers true when it has no list |
| `schedule` | Weekly grid, offset transitions |
| `sysnames` | System-names table; `Entry.Wildcard` says a row matched a name it does not list itself |
| `locations` | Allowed and effective location sets, Auto and Random helpers |
| `netclass` | Address classes for Rebind and the Sanity Gate, and the lab-build constant `AllowPrivatePairAddrs` (two files behind the `ctrlz_lab` tag) |
| `zone` | Endpoint hostname target and name servers, `Build`, the failover decision table as data (`Rows`, `Inputs`), the evaluator that runs it (`Unmet` and `TimerDue` say what keeps a node out of F3, for the admin page), the probe state machine, the flap, drain and `PeerDown` rules (contract 8a) |
| `route` | Hybrid resolver rule schema and matcher |
| `reason` | Failure codes shared by every decoder |
| `ctrlzshared` (module root) | The contract version a binary was built with (`ContractVersion`, from `VERSION`) |
| `wire` | Protobuf validators (pair table, push, peer view, free counters, activity, and from P5 the log batch and row, the counters batch and its rows, the Ack, the Domain Test messages), `ParseDecisionRef` and `FormatDecisionRef`, `LogRowCost`, `ZoneInput`, entry hash chain, `DecodeEntry` |
| `spool` | The sealed spool file (P5): `Sealer` and `Opener` seal and open a `LogBatch` or a `CountersBatch` with HPKE and zstd; the opener walks the plaintext before it decodes a row and yields one row at a time |
| `quarantine` | The apply transaction: a bad blob is set aside, the stream goes on |
| `appleprofile` | Apple DNS profile: request validation, the stored params and their canonical JSON, the stable PayloadIdentifier and UUIDs (the builder is the panel's `internal/mobileconfig`) |
| `xrayschema` | The allow-list of Xray configuration per release (outbounds only): a short closed list of keys with closed kinds, every other key unknown (accept_unknown), strict parse, folded keys, always-rejected keys, normal form, chain checks; `For(tag)`, `Newest()` (P4b 7.2) |
| `sharelink` | Share links (vless, vmess, trojan, ss, hysteria2) and pasted Xray configurations to candidate fragments (P4b 7.3); the corpus is in `fixtures/sharelink` |
| `manifest` | Signature check before parsing, bundle path checks, the bundle file (`ReadArchive` and `WriteArchive`, one USTAR archive, p6-ops 4.3), the future rule of `CheckManifestFresh` (`ErrFuture`, `VersionNumber`) and the closed file lists of a node (`CheckNodeFiles`) |
 line but `$ORIGIN` and `$TTL`, ZONEMD of RFC 8976 scheme 1 SHA-384, the DNSKEY set to the trust anchors, every RRSIG over SOA and ZONEMD, serial by RFC 1982, the date rule), `Digest`, `ParseAnchors` and `HasTag` (the files of `dns-root-data`), `CheckDNSKEYAnswer` (the proof half of the live-root test) and `Decide` (the four states of 8.3). The only package that may import `github.com/miekg/dns`; the signature checks are written here because miekg's own reads the wall clock |
| `enrollproof` | The Poll proof of possession: the signed input, its digest and the canonical-DER check the hub runs (node enrolment, p4-nodes 4.2) |
| `vectors` | Golden vectors, fixtures, the single runner and the reference harness |
| `gen` | Generated protobuf and gRPC code, committed so builds need no `buf` |
| `proto` | The `.proto` sources, `buf.yaml`, `buf.gen.yaml` |
| `cmd/sharedtool` | `hash`, `verify`, `sync`, `failover-vectors` |
| `internal/hygiene` | Tests that read this module's source and enforce the package rules |

Rules of the module, enforced by `internal/hygiene`: no `unsafe`; no `os`,
`net`, process or syscall access; no clock reads; no goroutines; no package-level
mutable state; `names` is the leaf; `blob`, `gtable` and `policy` never reach
the generated protobuf code; third-party imports only from the allowed list.

## Commands

```text
go -C shared build ./... && go -C shared vet ./... && go -C shared test ./...
go -C shared test ./names -run xxx -fuzz FuzzFromWire -fuzztime 20s     # any Fuzz target
buf lint                       # in shared/
buf generate                   # needs protoc-gen-go and protoc-gen-go-grpc on PATH
CTRLZ_WRITE_VECTORS=1 go test ./vectors -run TestGenerate   # rewrites blob.json and gtable.json
CTRLZ_WRITE_CORPUS=1 go test ./blob ./gtable ./wire -run TestWriteCorpus
go -C shared run ./cmd/sharedtool failover-vectors --out vectors/zone-failover.json   # the only way to change that file
```

The pinned generator versions are `protoc-gen-go` v1.36.12 and
`protoc-gen-go-grpc` v1.6.2. After `buf generate`, run `sharedtool hash` so
`CHECKSUMS` follows the new files.

## Golden vectors

`vectors/<group>.json` is one file per group: LF, UTF-8, unknown keys fail.
`vectors.Run(t, harness)` is the single runner. The panel runs
`vectors.Reference{}`; the node runs its own glue harness on the same files.
Evaluator groups name a fixture in `vectors/fixtures/` which is compiled with
`blob.Build` and `gtable.Builder` at test time.

A changed expectation needs its reason in the commit message. Expected values
that came from an independent tool (SHA-256 with `sha256sum`, HMAC with
`openssl`, SipHash from the authors' published vectors) say so in `why`.

`zone-answer` is written by hand and run through `vectors.ReferenceZone`, a
transcription of contract 8a.3 over `zone.Target` and `zone.NameServers`; the
node runs the same cases through its own answerer (`vectors.RunZoneAnswers`).
`pair-table-apply` is run through `vectors.ReferenceApply`, a model of the node's apply rules (contract 8a.4 and 8a.5) over `zone.FlagMap`, `zone.WithFlags`, `zone.Build` and the wire validators; the node runs the same cases over its real table writer (`vectors.RunPairTableApply`). A `path: "default"` case of `dnssec` and `qtype-matrix` asks for `policy.PostDefault` whatever profile the Endpoint has.
`zone-failover` is written by `sharedtool failover-vectors` from
`internal/failovergen`, which reads only the data `zone.Rows` and `zone.Inputs`
and calls no function of `zone`, so the cases are an independent oracle for the
evaluator; `TestCheckedInFileIsFresh` fails when the file is not what a fresh
run writes.

## Decisions taken in the implementation

The contract left these open or ambiguous. They are in force until someone
decides otherwise, and each is covered by a vector or a test.

- **Filter action.** The FLTS record is `filter_id, mode_wire` with no action
  field, so a filter hit is always **Block**. Filters that Redirect or Bypass
  would need a format change.
- **Filter table id.** `TableRef.wire_id` for a filter table is
  `(filter_id << 16) | mode_wire` (`policy.FilterWire`).
- **Redirect host needs a lookup.** The contract's list of lookups `Post` may
  make does not include the target of a Redirect-to-host. It makes one
  (`PreResult.SynthOnly`): the qname is not resolved first.
- **ANY.** Bypass and default answer ANY with RFC 8482 HINFO and never resolve
  it; `Decide` does not call the resolver for it.
- **Rebind** applies at stage `default` only (an explicit Bypass is exempt).
- **CNAME hops** skip the exfiltration check: it is about what the client typed.
- **Custom Block Response** treats an all-zero address as unset (NODATA).
- **Path over `:authority`.** In DoH form B the path's resolver id wins; an
  authority naming another resolver is ignored entirely, including its client.
- **`ParseHost` order.** The port is stripped first, then one trailing dot, so
  `x.zone.:443` (an FQDN authority, which curl and browsers send unchanged) is
  in the zone. `x.zone:443.` is not.
- **`ParseHost` zone choice (shared 1.16.0, T-345).** A host is judged under the
  longest zone it equals or lies below (`identity.HostZone`), so the order of
  `zones` never matters. Nested zones (`dns.example.com` and
  `dns.x.dns.example.com`) cannot be made by the panel since the 9.2 rule, but
  a row from before it, a restore or SQL can hold them; the first-match rule
  gave a name of the inner zone `malformed` when the outer came first, and the
  node picked a certificate by key order. No wire change: a 1.15 hub and a 1.16
  node (or the reverse) work together, and only a nested row parses differently.
- **Rule country codes** are checked for shape (two letters), not against an
  ISO table.
- **Glob labels** must be ASCII: the Punycode of a fragment is not a fragment of
  the Punycode.
- **Walk cap.** The CNAME walk looks at 32 hops at most.
- **Local system-name answers** use TTL 3600; the Android synthetic answer
  uses 60 as the contract says.
- **`golang.org/x/text/unicode/norm`** is imported directly for NFKC in
  `identity.SlugClient`. It was already in the build through `x/net/idna`.
  `hygiene` lists it as the one extra allowed import.
- **Quarantine** keeps non-binding fields of an Endpoint record (admin state,
  Authorized IPs) when its policy binding is rejected, so a `hard_disable` works
  while a blob is bad.
- **Review fixes (2026-11-06).** `quarantine.State.Pending` remembers the record
  an Endpoint put meant to bind when a blob was missing; the next `Apply` or
  `quarantine.Retry` switches it once the blob is there, and `Report.Promoted`
  says so. `manifest.Verify` takes the role from the payload type
  (`manifest.RoleFor`), not from the caller; the policy role ignores root and
  delegation expiry (use `DelegationExpired` to alert); `VerifyRoot`,
  `VerifyManifest`, `CheckManifestFresh` and `CheckRollbackTarget` are the
  rotation, typed-verify and anti-rollback helpers. `names.MaxUserInput` (1024
  bytes) is checked before IDNA in `ParseUser` and `rules.Parse`.
  `wire.ValidateGrantForward` decodes `source_prefix` and applies the width
  floors `MinGrantBits4` (16) and `MinGrantBits6` (32), which are placeholders
  until field measurement (contract 10.4). `netclass` classifies NAT64, 6to4,
  Teredo and IPv4-compatible addresses by the IPv4 address they carry, and
  Rebind also runs on the A set DNS64 is about to synthesize from.
- **Review fixes, second round (2026-11-06).** `ParseUser` strips exactly one
  trailing dot, no longer applies the IDNA hyphen rules (blocklists have
  `-ad.example.com`), and refuses a name whose last label is a number (`127.1`,
  `0x7f.1`); `ParseUserPart` is the same for a piece of a longer name. `netclass`
  adds `fec0::/10` and `192.88.99.0/24`. `locations` compares a city folded and
  shows the smaller spelling, with one comparison shared by regions. `manifest.Verify`
  takes the payload type the caller expects, `KeyID` is derived from the public
  key, a key listed twice or an `expires_at` of 0 on a root or grant is
  malformed, `VerifyManifest` takes the kind, `NewIndex` replaces the linear
  `CheckEntry`, and `CheckPath` refuses colons and DOS device names. `blob.Open`
  refuses two plain rules of one name and more than `MaxPlainRun` (8) on one hash.
  A Bogus answer with CD off no longer feeds the CNAME walk or the destination
  country. `wire.ValidateBlockPage`, `ValidateProofObservation`,
  `ValidateLearnedIP`, `ValidateBlockUnblockRequest`, `ValidateHeartbeat`,
  `ValidateApplyResult` and the single door `ValidateNodeMessage` exist, with a
  test that lists the members of the `NodeMessage` oneof; `quarantine.Apply`
  validates block pages; `ValidateActivityBatch` holds `client_label` to the
  client grammar (`names.ValidClientLabel`).
- **P0 gate fixes (2026-11-06).** `sign.v1.Root` names its root keys in
  `root_key_ids` (no derivation by exclusion) and `manifest.Verify` refuses an
  envelope with more than `MaxSignatures` signatures and verifies each key id
  once. A size or hash mismatch of a fetched blob is `quarantine.Report.Failed`,
  not a quarantined hash, and `State.Wanted` keeps every missing or damaged blob
  per hash so `Apply` and `Retry` fetch it again. `wire.MaxSectionName` is 16.
  A Bogus answer (CD off) is refused first in `shapeBypass`; Rebind reads the
  hints of HTTPS and SVCB records. `policy.AcceptGrant` takes a `GrantOffer`.
  `identity.ProofCode` takes a `netip.Addr`. `wire.ValidateLogRow` and
  `ValidateActivityBatch` take `now`; `ValidateLogBatch`,
  `ValidateCountersBatch` and `ValidateTelemetryMessage` exist. The vector runner
  fails on an unknown op, negative text cases carry `error_contains`, and
  `vectors/groups_test.go` lists the groups that must exist.

- **zone (P4 W1a).** `Rows()` and `Inputs()` are functions, not variables, because
  the module has no package-level mutable state. An age limit is `zone.Limit`:
  "from the last 15 s" is the half-open window (now-15 s, now], so a Heartbeat
  exactly 15 s old has passed it; the HeadNotice grace and the request age are
  the two "more than" limits (`Strict`). After a hub start, and when a node
  first enters the membership, `hb(X)` counts its 15 s from that moment (SC 8a.4 says so). The
  timers of a node's rows are in-memory and are cleared on a hub start and, by
  F0, for the nodes of a changed pair and for a node that leaves. A timed row
  starts counting on the tick on which its State and Inputs first hold, and at
  the end of the tick for a state a later row of that tick set (a Release starts
  F3's S on the tick of the Release). A request's own kind is the `op` key of a
  `request` event in `zone-failover`, because `kind` is the event's. Build's
  errors are `*zone.BuildError` whose `Msg` is a stable phrase.

- **D82, shared 1.11.0 (the third address).** `NodeEntry.free_ip`,
  `NodeConfig.free_bind_ip` and `free_advertised_ip`, the same two on
  `EnrollRequest`, and `HubMessage.role_hold` (`RoleHold { held }`) are new.
  `NodeConfig.proof_key` and `NodeMessage.proof_observation` are gone with their
  numbers and names reserved, and so is the `ProofObservation` message
  (`wire.ValidateProofObservation` with it), which is why the buf baseline moved in
  the same change. `identity.ProofCode` stays until the hub stops calling it.
  `wire.ValidateFreeAddrs` is the one rule for both free addresses (both or
  neither, no IPv4-embedding form, never equal to the node's own dns or proxy
  address after Unmap); `ValidateNodeConfig` and `ValidateEnrollFreeAddrs` call it,
  and `ValidatePairTable` refuses a `free_ip` equal to any dns_ip, proxy_ip or
  other free_ip of the table, of an embedding form, or not public outside a lab
  build. `wire.MinFreeIPNodeVersion` and `NodeVersionAtLeast` are the version gate
  of SC 5.2b; `netclass.EmbedsIPv4` names the five forms.

- **P6 C0, shared 1.12.0 (the catalogue).** `TableKind` gains `NO_REDIRECT = 4`
  and `CatalogRef.rewrites` (`RewriteRow`, `RewriteKind`, at most
  `wire.MaxCatalogRewrites` = 2,000) is new; all additive, `buf breaking`
  against 1.11.0 is clean. `wire.ValidateCatalog` keys a table by kind and wire id
  in a `uint64` (the old `uint32` key lost a kind of 4), takes kinds 1 to 4,
  wants wire_id 0 and one table for each of kinds 2 to 4, a size from 1 to
  `wire.MaxTableBlob` (512 MiB) and a key that is not all zero, and holds a rewrite
  to canonical lower-case wire names, no name twice in one kind and a target in
  `wire.RewriteTargets()` (a function, so the list cannot be changed) that
  belongs to its kind (`wire.RewriteTargetsOf`: Google, Bing and DuckDuckGo for
  Safe Search, the two YouTube hosts for YouTube). A nil table or location is
  refused, not a panic.
  `gtable.WriteKeys` and `WriteCategories` write the bytes `Builder.Build`
  writes (the tests compare them on random inputs and a fuzz target does for
  kinds 1, 3 and 4); `WriteCategories` refuses an input built for another version or
  key. `Table.KeyAt(i)` returns `(key, ok)`. `noredirect.FromTable` refuses a
  table of another kind and returns `(List, error)`. `policy.NewCatalog` takes the
  no-redirect table as its fourth argument and holds it to the one key and version
  (its depth does not widen `MaxDepth`); `policy.NewCatalogSet(c)` builds the set and
  refuses a never-proxied table with no entry, which would answer "not Iranian" for
  every name.
  `route.ServiceTag` and `ParseServiceTag` are `geosite:svc-<wire>`, a positive
  uint32 in canonical decimal. Vector groups `catalog-ref`, `rewrites` and `categories` (the merge of a category
  table against a brute-force map) are new,
  `gtable`, `no-redirect` and `route` grew, and `Fixture.NoRedirectTable` is the
  kind 4 table of a fixture, which the reference harness judges D42 through.

- **P5 A2, shared 1.13.0 (analytics contract, p5-analytics 3.2).** All additive;
  `buf breaking` against the committed baseline is clean. `StackRecord` has
  `profile1_id = 7` and `profile2_id = 8` (`wire.ValidateStack`: empty or 16
  bytes, the second only beside its hash), `policy.Stack.ProfileIDs` and
  `policy.RefDegraded = 7` exist and `Decide` reads neither. `Counter` gains
  `client_id`, `profile_id`, `profile2_id` and `refusal` (`RefusalReason`), and
  `CategoryCounter` and `CounterRows` are new. `CountersBatch.counters` (field 3,
  which no node sent) is reserved and the batch gains `ephemeral_pub`, `sealed`,
  `lost` and `window`: exactly one of `free`, `sealed` and `lost`, a window of 300
  or 1800 seconds with a `bucket_start` that is a multiple of it, `lost` up to 35
  days old. `wire.ValidateCounterRows` (and `CounterRowsCheck`, which `spool` runs
  item by item) holds each count to 1 and to `MaxHeartbeatQPS` x window, refuses a
  key twice and more than 20,000 items. `ValidateLogBatch` wants an empty nonce, at
  most 20,000 rows and 2 MiB sealed; `ValidateLogRow` parses `decision_ref` with
  `ParseDecisionRef` (the one grammar: empty, `rule:<32 lower hex>`,
  `service:<u32>`, `filter:<u16>`, `exfiltration`, `default`, `system`,
  `degraded`; numbers in canonical decimal), bounds `traffic_cat` to 16 bits and the
  names of `cname_chain` to `MaxLogChainBytes` 1024 wire bytes; `LogRowCost` is 1 plus
  one for each whole 256 bytes of a row. `Ack.refused` is `AckRefusal`
  (`UNSPECIFIED` is none, `INVALID`, `FULL`, `RATE`) and `wire.ValidateAck` refuses a
  durable refusal. `Heartbeat` gains `spool_bytes = 21` and `spool_dropped_rows = 22`;
  `ActivityBatch` gains `dropped_endpoints = 3` (at most 20,000 ids of 16 bytes) and
  `dropped_more = 4`. `DomainTest` is `HubMessage` field 10 and `DomainTestResult`
  is `NodeMessage` field 10, each with its validator
  (`ValidateDomainTest`, `ValidateDomainTestResult`: 32 KiB, 64 answers, 64 trace
  steps, printable ASCII of at most 256 bytes). `NodeFault` gains
  `NODE_FAULT_FREE_BIND_FAILED = 10` (D83 choice 2): 5 is P4b's, 6 to 9 are P6's, and no
  spec reserves 10; `ValidateHeartbeat` takes every value the enum defines, so a
  value a later phase adds needs no second edit. `spool` seals with DHKEM(X25519,
  HKDF-SHA256), HKDF-SHA256 and AES-256-GCM, info `ctrlz-logbatch-v1` or
  `ctrlz-counters-v1`, the header in the AAD, zstd by `EncodeAll`/`DecodeAll` with
  one-way concurrency and a 4 MiB decoder bound; `github.com/klauspost/compress/zstd`
  is the one new library and may be imported by `spool` alone. Vector groups
  `spool-seal` (batches sealed once under a fixed key, written by
  `CTRLZ_WRITE_VECTORS=1 go test ./spool -run TestWriteSpoolVectors`; without the variable the same test rebuilds the cases and compares all but the random bytes with the committed file), `decision-ref`,
  `counters-validate`, `stack-validate` and `domain-test-validate` are new, and
  `telemetry-validate` grew: its `free_counters` input no longer has the plain
  `counters` field.

**P6 O1 (p6-ops 4.3, 7.4, 11.3).** The bundle file reader is hand-written on purpose: `archive/tar` accepts PAX and GNU extensions, which are ways to put a file on disk under a name the manifest does not list. `ReadArchive` verifies entry 1 and its freshness before it asks the reader for another byte (it leaves even the padding of entry 1 unread), and then writes `manifest.json` and each file through the caller's `open`. `NodeConfig` gained `root_chain` (23) and `wanted_bundles` (24), `Heartbeat` the fields 23 to 27 and `NodeFault` the values 6 to 9. The spec counted on 20 and 21 for the first two, which D82 took for the free addresses. Their validators are in `wire/validate_p6.go`. Vector groups `bundle-archive` and `root-chain` build their inputs from a recipe with the vector keys.

**P6 O8a (p6-ops 8.1 to 8.3, 11.3).** `rootzone` is pure: no clock, file or network, so a node can run the same `Check` with the date rule off and the panel with it on. The proof is the ZONEMD digest plus the signatures over the digest (a root zone's NS and glue records are unsigned, so the digest is what binds them), and `Check` returns the zone written again in canonical form: a node writes that to disk and never the bytes it received. Every RRSIG over SOA and over ZONEMD must verify, so a false one beside the real one is refused. Only the algorithms a root can use are checked (RSA/SHA-256 and SHA-512, ECDSA P-256 and P-384, Ed25519); an RRSIG of another algorithm over SOA or ZONEMD refuses the zone. The compiled-in anchors of the panel (tags 38696 and 20326) are the panel's, not this package's: `ParseAnchors` reads them from text. `miekg/dns` v1.1.73 is the one new library. Vector group `zonemd` carries zones made by `internal/zonemake` from fixed Ed25519 seeds, and the digest example of RFC 8976 A.1.

**Shared 1.14.0 (P6 shared package; the items the P4b gate left).** `ValidateHeartbeat` keeps a `NodeFault` number it does not define (G-XG-32: 0, a negative one, a repeat and a list over `MaxHeartbeatFaults` 32 are still refused, `wire.KnownNodeFault` tells the hub which are its own), so a node on a newer shared no longer loses its Heartbeat at a hub on this one. `XrayUpgradeState.blocked = 5` is the node's own "given up" (G-PG1-19; refused beside `ok` or with no version). `netclass.ClassOf` classes a zoned address by the address without its zone and never as public, and `InLocalNAT64` and `EmbeddedV4` set a zone aside too (G-PG1-20; the panel's migration 0114 makes the `probe_urls` CHECK refuse `%`). `Heartbeat.locations` is capped at `MaxHeartbeatLocations` (128, twice `MaxXrayConfigs`: the union of the running and the wanted configs, G-PG1-21). A positive bundle kind, a `BundleReport.state` above 3 or a `root_zone.state` above 4 that this shared does not define passes `ValidateHeartbeat` and `ValidateNodeConfig`, and `wire.KnownBundleKind`, `KnownBundleState` and `KnownRootZoneState` tell the consumer to skip it. `manifest.ReadArchive` refuses a nil `highest` (`ErrBadArchive`), and `rootzone.Check` refuses more than `MaxRRSIGsPerRRset` (16) distinct RRSIGs over one apex RRset before any signature check. `ValidateCatalog` holds a reference to `MaxCatalogTables` 1,024 tables and `MaxCatalogRef` 2 MiB marshalled, the caps of the node's socket (N1C-r1-7). The grants model of `vectors` follows p4b-proxy: `joinsKind2` (a kind 2 entry is joined only by a holder of its account, g-006) and the share rule inside the shared half of the pool (g-027 moves to `node_conns` 64, g-040 pins the first-source rule at 8); `catalog-ref` and `telemetry-validate` grew, and their input types gained `filter_repeat`, `pad_to`, `locations` and `upgrade`. What an older hub does with each new message is in shared-contract 12, "Release record, shared 1.14.0".

## Not here yet

- `xrayschema` and `sharelink` (contract 14) and their vector groups `xray` and
  `sharelink`: P4b. `appleprofile` is here since P3, with its vector group.
- The `grants` vector group: the Grant table lives in the node (contract 10.4),
  so there is nothing in this module to run it against: P4b, with the node's
  table. `Final.Widenable`, `WantGrant` and `AcceptGrant` are here and tested.
- A fuzz target for the `manifest.Verify` envelope path.
- `wire` validators for the hub-to-node messages (`HubMessage`); the node-to-hub
  ones are all in `ValidateNodeMessage`.
- Open questions 1 to 9 of contract section 18 stand.
