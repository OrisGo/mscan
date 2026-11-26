///|
async test "timeouts and resource failures never become closed ports" {
  @async.with_timeout(1, () => @async.sleep(10000)) catch {
    err => assert_eq(classify(err), TimedOut)
  }
  assert_eq(classify(Failure("resource failure")), Failed)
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
  })
}
