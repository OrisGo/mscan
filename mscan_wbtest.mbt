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
