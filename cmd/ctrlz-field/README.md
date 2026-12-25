# ctrlz-field

The field tool of `docs/specs/p4b-proxy.md` 15.8 (T-006, T-058, T-415 to T-417, T-543). One static
binary for Windows, macOS and Linux (amd64 and arm64), which the owner runs on a laptop on each
operator line. It measures a test Endpoint, writes one JSON report, and keeps every address, name
and path it was given out of that report.

Build all six binaries with `scripts/build-field.sh` (`CGO_ENABLED=0`, nothing else to install).

## What it measures

| Part | Flag value | What it does |
|---|---|---|
| Reach | `reach` | UDP and TCP 53, TCP 443 (DoH), UDP 443 (DoH3), TCP 853 (DoT), UDP 853 (DoQ) on `DNS_IP`; TCP 80, TCP 443 and UDP 443 on `PROXY_IP` (UDP 443 must stay closed, T-056); UDP and TCP 53 on `FREE_IP` when given |
| Injection | `injection` | known injected names asked on each resolver path (this laptop, Plain, DoH, DoT, DoQ, DoH3, `FREE_IP`, each `--resolver`); counts answers in 10.10.34.0/24 |
| SNI | `sni` | each redirected name is asked by Plain, DoH, DoT, DoQ and DoH3, then `PROXY_IP:443` gets a ClientHello for it, whole and split inside the name; connect time, TLS success, resets and when they come; the same for a name with no Grant |
| Exits | `exits` | test names whose A is 127.0.0.1 or 169.254.169.254, through each config: a ClientHello on 443 and a GET on 80; no byte may come back |
| TTL and failover | `ttl` | TTL a resolver of the line hands out for the Endpoint host name; with `--fallback-ip` also reference clients that re-resolve and that hold a connection, around a `hold_primary` mark |
| PROXY_IP block | `proxyblock` | DNS and Block answers before, while we drop `PROXY_IP` (mark `drop_proxy_ip`), and after |
| CGNAT | `cgnat` | no measurement of its own: prints and records a mark before and after every part |

## Marks

The tool does no SSH. At a mark it prints `MARK n part phase at TIME`, records it in the report and
waits (`--mark-wait`, default 15 s, or Enter with `--mark-enter`). The owner reads the line out; we then
read the node's grant counters (`ctrlz-node grants-stats`, 4.3) over SSH, hold the primary, or drop
`PROXY_IP`.

## The claim (D82)

Plain DNS on `DNS_IP` answers only a source claimed by the Endpoint's claim link, and gives `REFUSED`
to the rest. Press the link from the line first. A `REFUSED` is reported as `unclaimed`, never as a
block. `--wait-claim 5m` waits for it.

## Run

```text
ctrlz-field --dns-ip A --proxy-ip B [--free-ip C] [--fallback-ip D] \
  --name ID.dns.DOMAIN [--doh-path /dns-query/TOKEN] \
  --names names.txt --exit-list exits.txt --line mci-tehran-sim
```

`names.txt` has one redirected name a line (the first 200 are used). `exits.txt` has `LABEL KIND NAME`
a line, KIND `loopback` or `metadata`. `#` starts a comment. Run `ctrlz-field -h` for every flag.

## What the report holds

Outcomes are fixed words (`ok`, `timeout`, `reset`, `refused`, `eof`, `tls_alert`, `cert`, ...), never
the text of an error. Answers appear as a class (primary, fallback, injected, the PROXY_IP) and never
as an address. Before it writes, the tool checks the finished file against every address, name, id and
path it was given, and writes nothing (exit code 3) if one is there. Exit codes: 0 ok, 2 usage, 3 leak,
4 write error.

## Phones

`CHECKLIST.fa.md` (read by the owner) and `CHECKLIST.en.md` list what is done by hand on phones and
other clients.
