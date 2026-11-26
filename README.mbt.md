# mscan

MoonBit native-first TCP scanner, independently implemented with inspiration from
[RustScan](https://github.com/bee-san/RustScan) and
[fscan](https://github.com/shadow1ng/fscan). See [ROADMAP.md](ROADMAP.md) for stages.

## Build and run

Tested with MoonBit `0.1.20261126 (ccd306a)` on Linux. Uses the bundled
`moonbitlang/core/async` APIs; no external Mooncakes dependencies. Async APIs are
evolving, so use this toolchain or verify compatibility with a newer one.

```sh
moon run --target native cmd/main -- --help
moon run --target native cmd/main -- 127.0.0.1 -p 1-1024 --all --format jsonl
moon run --target native cmd/main -- -f targets.txt --exclude 192.0.2.0/28 --rate 100
moon build --target native --release
```

The release executable is `_build/native/release/build/cmd/main/main.exe`.
Use `--output results.jsonl --format jsonl` to also stream results to a new file.
Existing files are refused. Only open ports are emitted by default; `--all`
includes `closed`, `timed_out`, and `failed`. Summary is written to stderr.

- Inputs: IPv4, IPv6 literals, hostnames, IPv4 CIDR, target files with one target
  per line and optional `#` comments. Repeated and overlapping IPv4 ranges merge.
- Hostnames resolve to one address per scan. Numeric addresses bypass DNS.
  Explicit IPv4/IPv6 exclusions also apply after DNS resolution. Excluding a
  hostname excludes that name; it does not resolve the exclusion to every IP.
- CIDRs include network and broadcast addresses, and are iterated lazily.
  IPv6 CIDR expansion is not implemented.
- Fixed workers bound active connections and reporting. `--concurrency` and
  `--rate` independently control concurrency and starts per second. Rate is
  conservative at millisecond granularity (0 means unlimited; maximum 1000).
- TCP refusal means `closed`; timeouts remain `timed_out`; DNS, routing, and
  resource errors are `failed`. A timeout does not prove a host is offline.
- SIGINT/SIGTERM cancel workers and close files/sockets. Partial results already
  written remain available; exit status is 130. Other statuses: 0 completed,
  1 scan/IO error, 2 invalid arguments. Closed/timed-out ports alone return 0.

JSONL records contain `target`, `address`, `port`, `state`, `elapsed_ms`, and
`error` (a string or null), plus optional `service` and `probe_error` fields.
Result order follows completion, not target order.
Target file entries are stored in memory, but CIDRs and host × port jobs are not
expanded into arrays. Numeric targets reached through multiple DNS names can be
scanned more than once.

## Service discovery

Use `--probe banner|http|https|auto` to inspect open connections. Auto selects
HTTPS on 443/8443/9443, HTTP on 80/8000/8008/8080/8081/8888, and passive banners
elsewhere. Select http/https explicitly for custom ports. Ports guide probe
selection; actual response evidence determines the reported service.

`--probe-timeout` bounds each probe (default 1500 ms), and `--max-probe-bytes`
bounds response collection (default 16 KiB; maximum 1 MiB). Probe failures do
not change an open port to closed. Partial evidence survives probe timeouts.
HTTP/1.x identity responses are inspected for status, Server, Location and
simple `<title>` tags; compressed/chunked body decoding and HTML entity decoding
are not implemented. Redirects are recorded, never followed. Response caps are
reported with `truncated`. Terminal titles have control characters removed.

TLS probes collect the leaf certificate as DER/base64 (up to 64 KiB).
They permit self-signed certificates for inventory; `tls_verified` is false.
Certificate subject/expiry parsing is not implemented. Native TLS requires the
system OpenSSL libraries on Linux. `tests/tls_smoke.mbtx` uses the OpenSSL CLI
to create a temporary self-signed HTTPS fixture.

## Validation commands

Run `moon run --target native tests/verify.mbtx` for debug and release tests,
release build, both CLI fixtures, generated interfaces and formatting.
The Linux GitHub Actions workflow runs this same verification; remote CI results
are only available after pushing. Windows/macOS native are not yet verified.

`moon run --target native tests/bench.mbtx` records five 1024-port loopback scan
timings including process startup, without enforcing hardware-dependent thresholds.
Build in release mode first and compare samples on the same machine/toolchain.

```sh
moon check --target native --deny-warn
moon test --target native
moon info --target native
moon fmt
moon build --target native --release
moon run --target native tests/cli_smoke.mbtx
moon run --target native tests/tls_smoke.mbtx
```

Tests create ephemeral loopback listeners and do not scan external hosts.
On systems where ccache's compiler directory has no `ar`, place `/usr/bin`
before the ccache directory in PATH when running MoonBit build commands.

## Workflow controls

- `--retries N --retry-delay MS`: retries only failed/timed-out TCP connects;
  closed ports and probe failures are not retried. DNS failures are cached for
  the scan. Each attempt obeys the shared rate limit. `attempts` is 0 for DNS
  failures and otherwise counts TCP attempts; elapsed time includes retry waits.
- `--deadline MS`: global wall-time budget including input/output and Nmap;
  cancels work and retains written results, returning 124.
- `--progress MS`: writes completed/open counts and elapsed time to stderr on
  result completion, at most once per interval. Final summary always appears
  after a completed scan; stalled scans have no periodic completion updates.
- `--format csv`: header plus quoted CSV rows, including service evidence as JSON.
- `--nmap PATH`: invokes the chosen executable after scanning, using `-sT -sV
  -Pn -n -p PORTS ADDRESS`, with `-6` for IPv6. Output goes to stderr. At most
  1000 ports are passed per invocation. Only this option retains discovered open
  endpoints in memory. An integration fixture verifies invocation; a real Nmap
  installation is not present in the local verification environment.

The CLI exits 1 if a Nmap subprocess fails. No shell interprets target arguments.

## Fingerprints and detectors

```sh
moon run --target native cmd/main -- 127.0.0.1 -p 8080 --probe http --checks --rules fingerprints/example.json --format jsonl
```

`--checks` adds inventory observations (SSH banner, HTTP Server header and TLS
certificate collection). `--rules` loads schema-v1 substring fingerprints, e.g.:

```json
{"version":1,"rules":[{"id":"nginx","name":"nginx server","field":"server","contains":"nginx"}]}
```

Fields: `protocol`, `banner`, `server`, `title`, `location`, `http_status`.
Matching is ASCII case insensitive. Files are capped at 1 MiB, rule counts at
256, and names/match strings at 256 characters; duplicate IDs/JSON keys and
unknown schema versions are rejected. Evidence in rule findings is capped at
1024 UTF-16 units. Findings identify observed products/services, not confirmed
vulnerabilities. When detectors are enabled without `--probe`, auto probing is
selected; explicit probe modes remain available for arbitrary ports.

Library extensions implement the public `Detector` trait and use `detect` on a
`ScanResult`. Each detector has a cooperative time budget (`--detector-timeout`,
default 100 ms); endpoint findings have a result cap (`--max-findings`, default
32). Failures/timeouts are collected in `detection.errors`. Detectors inspect
existing evidence and issue zero additional requests. Statically linked custom
detectors are trusted code and must honor this contract and yield to cancellation;
this is not a sandbox for arbitrary native code. Built-in detectors obey it.

Active vulnerability/authentication checks are not implemented in this baseline.

## Library example

```mbt check
///|
test {
  assert_eq(@mscan.parse_ports("443,80-81,80"), [80, 81, 443])
  let plan = @mscan.TargetPlan::parse(["192.0.2.0/30"], exclude=["192.0.2.1"])
  assert_eq(plan.hosts().collect(), ["192.0.2.0", "192.0.2.2", "192.0.2.3"])
}
```
