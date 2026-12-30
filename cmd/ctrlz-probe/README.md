# ctrlz-probe

The QUIC client of the VM lab (`docs/specs/p6-ops.md` 11.6). The lab client machine has Python 3 and
no route out, and Python's standard library has no QUIC, so `client-tools.py` answers plain, DoT and
DoH, and this binary answers DoQ and DoH3. It uses the same client code as `ctrlz-field`
(`internal/field`, quic-go), so there is one QUIC client to keep up to date. It is a lab tool; no
customer path runs it.

```text
ctrlz-probe --proto doq|doh3 --server IP --sni NAME --ca FILE --name QNAME [--path /dns-query] [--port N] [--timeout 5s]
```

| Flag | Meaning |
|---|---|
| `--proto` | `doq` (UDP 853) or `doh3` (UDP 443) |
| `--server` | the node's address, an IP literal: the tool never looks a name up |
| `--sni` | the TLS name, and the host of the DoH3 URL |
| `--ca` | PEM file of the trusted CA (every certificate in it is a trust anchor). Without it the system roots are used. Certificates are always verified |
| `--name` | the name to ask for, type A |
| `--path` | DoH3 path, `/dns-query` by default |
| `--port` | override the port; only a test needs it |
| `--timeout` | time for the whole question, 5 s by default (100 ms to 1 m) |

## Output

One line on stdout, the shape `client-tools.py query` prints: `RCODE<TAB>FIRST_A`.

```text
NOERROR	10.77.0.1
NXDOMAIN	-
FAIL	-
```

- Exit 0: a DNS answer came back, whatever its rcode. An NXDOMAIN or REFUSED is an answer; the
  judge reads the rcode word. `FIRST_A` is `-` when the answer holds no A record.
- Exit 1: no answer came (timeout, certificate, reset, HTTP status, bad reply). stdout is `FAIL<TAB>-`.
  stderr gives only the kind in words, never an address or a name.
- Exit 2: a bad command line; nothing on stdout.

The tool writes no file and logs nothing but that one stderr line.

## Build

Static, no new module:

```text
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o ctrlz-probe ./cmd/ctrlz-probe
```

## Test

`go test -run TestProbe ./cmd/ctrlz-probe`: in-process DoQ and DoH3 servers on loopback with a
self-signed certificate. The real check, against a lab node over the VM network, is the `protocols`
step of the vmlab run.
