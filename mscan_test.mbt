///|
test "ports are sorted, unique, inclusive and bounded" {
  assert_eq(@mscan.parse_ports("443, 80-82,81,65535"), [80, 81, 82, 443, 65535])
  assert_eq(@mscan.parse_ports("1-65535").length(), 65535)
  for
    input in [
      "", "0", "65536", "80-1", "1-2-3", "-1", "1,", "abc", "99999999999999",
    ] {
    try @mscan.parse_ports(input) catch {
      @mscan.InputError(_) => ()
    } noraise {
      _ => fail("expected invalid ports: \{input}")
    }
  }
}

///|
test "CIDR normalization, overlap and range subtraction" {
  let plan = @mscan.TargetPlan::parse(
    ["192.0.2.3/30", "192.0.2.1", "192.0.2.4/31", "LOCALHOST", "localhost"],
    exclude=["192.0.2.1", "192.0.2.4/31"],
  )
  assert_eq(plan.hosts().collect(), [
    "192.0.2.0", "192.0.2.2", "192.0.2.3", "localhost",
  ])
  assert_eq(plan.hosts().collect(), plan.hosts().collect())
}

///|
test "IPv6 CIDR inputs report the unsupported feature explicitly" {
  for target in ["::1/64", "[::1]/128"] {
    try @mscan.TargetPlan::parse([target]) catch {
      @mscan.InputError(message) =>
        assert_true(message.contains("IPv6 CIDR"), msg=message)
    } noraise {
      _ => fail("expected IPv6 CIDR rejection")
    }
  }
  try @mscan.Scope::parse(["::1/64"]) catch {
    @mscan.InputError(message) =>
      assert_true(message.contains("IPv6 CIDR"), msg=message)
  } noraise {
    _ => fail("expected IPv6 CIDR scope rejection")
  }
}

///|
test "huge CIDRs stay lazy, including boundary addresses" {
  let plan = @mscan.TargetPlan::parse(["0.0.0.0/0"])
  assert_eq(plan.hosts().take(3).collect(), ["0.0.0.0", "0.0.0.1", "0.0.0.2"])
  assert_eq(
    @mscan.TargetPlan::parse(["0.0.0.0/0"], exclude=["0.0.0.0/0"])
    .hosts()
    .count(),
    0,
  )
  assert_eq(
    @mscan.TargetPlan::parse(["255.255.255.255/32"]).hosts().collect(),
    ["255.255.255.255"],
  )
  assert_eq(
    @mscan.TargetPlan::parse(["0.0.0.0/0"], exclude=["0.0.0.0/1", "128.0.0.0/1"])
    .hosts()
    .count(),
    0,
  )
}

///|
test "IPv6 and host exclusions are normalized" {
  let plan = @mscan.TargetPlan::parse(["::1", "[::1]", "EXAMPLE.COM."], exclude=[
    "example.com", "[::1]",
  ])
  assert_eq(plan.hosts().count(), 0)
  assert_eq(@mscan.TargetPlan::parse(["::1", "[::1]"]).hosts().count(), 1)
  for
    input in [
      "192.0.2.1/33", "1.2.3.999", "http://localhost", "x:80", "-host", "a..b", "",
      "/0",
    ] {
    try @mscan.TargetPlan::parse([input]) catch {
      @mscan.InputError(_) => ()
    } noraise {
      _ => fail("expected invalid target: \{input}")
    }
  }
}

///|
async test "scan detects open and closed loopback ports" {
  let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
  let open_port = server.local_addr().port.to_int()
  defer server.close()
  let reservation = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
  let closed_port = reservation.local_addr().port.to_int()
  reservation.close()
  let results : Array[@mscan.ScanResult] = []
  let summary = @mscan.scan(
    @mscan.TargetPlan::parse(["127.0.0.1"]),
    [open_port, closed_port],
    concurrency=2,
    on_result=result => results.push(result),
  )
  assert_eq(summary.completed, 2)
  assert_eq(summary.open, 1)
  let detail = results
    .map(r => {
      r.port.to_string() +
      ":" +
      r.state.to_string() +
      ":" +
      r.error.unwrap_or("none")
    })
    .join(", ")
  if @async.platform is Windows {
    // The current Windows async runtime can surface a refused loopback connect
    // as a timeout instead of an OsError. Never accept open or failed here.
    assert_true(
      results.any(r => {
        r.port == closed_port &&
        r.state is (Closed | TimedOut) &&
        r.error is Some(_)
      }),
      msg="results: " + detail,
    )
  } else {
    assert_eq(summary.closed, 1, msg="results: " + detail)
    assert_true(
      results.any(r => {
        r.port == closed_port && r.state == Closed && r.error is Some(_)
      }),
      msg="results: " + detail,
    )
  }
  assert_true(
    results.any(r => r.port == open_port && r.state == Open && r.error is None),
  )
}

///|
async test "hostname resolution honors IP exclusions" {
  let results : Array[@mscan.ScanResult] = []
  let summary = @mscan.scan(
    @mscan.TargetPlan::parse(["localhost"], exclude=["127.0.0.0/8", "::1"]),
    [80],
    on_result=r => results.push(r),
  )
  assert_eq(summary.completed, 0)
  assert_eq(results.length(), 0)
}

///|
async test "rate gate spaces attempts and callback is serialized" {
  let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let start = @async.now()
  let mut reporting = false
  let summary = @mscan.scan(
    @mscan.TargetPlan::parse(["127.0.0.1"]),
    [
      server.local_addr().port.to_int(),
      server.local_addr().port.to_int(),
      server.local_addr().port.to_int(),
    ],
    concurrency=3,
    rate=20,
    on_result=_ => {
      assert_false(reporting)
      reporting = true
      @async.sleep(5)
      reporting = false
    },
  )
  assert_eq(summary.open, 3)
  assert_true(@async.now() - start >= 90)
}

///|
async test "cancellation stops workers and releases reporter lock" {
  let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let mut reported = 0
  let cancelled = @async.with_timeout_opt(30, () => {
    @mscan.scan(
      @mscan.TargetPlan::parse(["127.0.0.1"]),
      [server.local_addr().port.to_int(), server.local_addr().port.to_int()],
      concurrency=2,
      on_result=_ => {
        reported += 1
        @async.sleep(10000)
      },
    )
  })
  assert_true(cancelled is None)
  let before = reported
  @async.sleep(10)
  assert_eq(reported, before)
  assert_true(reported >= 1 && reported <= 2)
}

///|
async test "report errors propagate instead of becoming failed ports" {
  let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  try
    @mscan.scan(
      @mscan.TargetPlan::parse(["127.0.0.1"]),
      [server.local_addr().port.to_int()],
      on_result=_ => raise Failure("writer failed"),
    )
  catch {
    Failure(message) => assert_eq(message, "writer failed")
    err => raise err
  } noraise {
    _ => fail("expected callback failure")
  }
}
