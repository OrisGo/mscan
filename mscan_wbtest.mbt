///|
async test "timeouts and resource failures never become closed ports" {
  try @async.with_timeout(1, () => @async.sleep(10000)) catch {
    err => assert_eq(classify(err), TimedOut)
  } noraise {
    _ => fail("expected timeout")
  }
  assert_eq(classify(Failure("resource failure")), Failed)
}

///|
test "Winsock refusal and timeout codes map to closed and timed out" {
  assert_eq(
    classify(@os_error.OsError::from_errno(10061, context="fixture")),
    Closed,
  )
  assert_eq(
    classify(@os_error.OsError::from_errno(10060, context="fixture")),
    TimedOut,
  )
  assert_eq(
    classify(@os_error.OsError::from_errno(10065, context="fixture")),
    Failed,
  )
}

///|
test "JSONL state and escaping are stable" {
  let result : ScanResult = {
    target: "example.com",
    address: "127.0.0.1",
    port: 443,
    state: TimedOut,
    elapsed_ms: 100,
    error: Some("line\nquote\""),
    service: None,
    probe_error: None,
    attempts: 1,
    detection: None,
  }
  json_inspect(result.to_json(), content={
    "target": "example.com",
    "address": "127.0.0.1",
    "port": 443,
    "state": "timed_out",
    "elapsed_ms": 100,
    "error": "line\nquote\"",
    "service": null,
    "probe_error": null,
    "attempts": 1,
    "detection": null,
  })
}

///|
test "text output quotes free-form evidence and moves elapsed last" {
  let result : ScanResult = {
    target: "example.com",
    address: "127.0.0.1",
    port: 443,
    state: Open,
    elapsed_ms: 12,
    error: None,
    service: Some({
      protocol: "https",
      banner: None,
      http_status: Some(200),
      title: Some("Welcome to My App"),
      server: Some("nginx"),
      location: Some("/home"),
      certificate_der_base64: Some("ZGVy"),
      certificate: Some({
        subject: "CN=example.com",
        issuer: "CN=Test CA",
        not_before: "2026-01-01T00:00:00Z",
        not_after: "2027-01-01T00:00:00Z",
        sha256_fingerprint: "00ff",
        dns_names: ["example.com"],
        ip_addresses: [],
        verification: {
          status: "verified",
          verification_scope: "leaf",
          trust_source: "system",
          detail: "",
        },
      }),
      certificate_error: None,
      truncated: false,
    }),
    probe_error: Some("probe timed out"),
    attempts: 1,
    detection: Some({
      findings: [
        { id: "http.server", name: "server", evidence: "nginx", },
        { id: "rule with space", name: "spaced", evidence: "x", },
      ],
      errors: ["detector: timeout"],
      truncated: false,
    }),
  }
  assert_eq(
    result.to_text(),
    "127.0.0.1:443 open service=https status=200 title=\"Welcome to My App\" server=nginx location=/home cert_subject=\"CN=example.com\" cert_sha256=00ff cert_verify=verified findings=http.server,\"rule with space\" probe_error=\"probe timed out\" detector_errors=1 target=example.com elapsed_ms=12",
  )
  let plain : ScanResult = {
    target: "127.0.0.1",
    address: "127.0.0.1",
    port: 80,
    state: Closed,
    elapsed_ms: 3,
    error: Some("refused \"x\""),
    service: None,
    probe_error: None,
    attempts: 1,
    detection: None,
  }
  assert_eq(
    plain.to_text(),
    "127.0.0.1:80 closed error=\"refused \\\"x\\\"\" elapsed_ms=3",
  )
}
