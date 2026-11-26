///|
async test "retries count attempts and preserve final evidence" {
  let mut calls = 0
  let result = retry_connection(2, 0, () => {
    calls += 1
    {
      target: "fixture",
      address: "127.0.0.1",
      port: 80,
      state: if calls == 3 {
        Open
      } else {
        TimedOut
      },
      elapsed_ms: 0,
      error: None,
      service: None,
      probe_error: None,
      attempts: 1,
      detection: None,
    }
  })
  assert_eq(calls, 3)
  assert_eq(result.attempts, 3)
  assert_eq(result.state, Open)
  let closed = retry_connection(10, 0, () => {
    calls += 1
    { ..result, state: Closed, }
  })
  assert_eq(closed.attempts, 1)
  assert_eq(calls, 4)
}

///|
test "CSV quotes separators, quotes and newlines" {
  assert_eq(csv_field("hello,\"world\"\n"), "\"hello,\"\"world\"\"\n\"")
}
