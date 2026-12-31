///|
test "scope defaults to loopback and canonicalizes mapped IPv6" {
  let scope = @mscan.Scope::loopback()
  assert_true(scope.contains("127.0.0.1"))
  assert_true(scope.contains("::1"))
  assert_true(scope.contains("::ffff:127.0.0.1"))
  assert_false(scope.contains("192.0.2.1"))
  assert_false(scope.contains("::ffff:192.0.2.1"))
  for entry in ["localhost", "example.com", "https://example.com", "::/0"] {
    try @mscan.Scope::parse([entry]) catch {
      @mscan.InputError(_) => ()
    } noraise {
      _ => fail("scope entries must be numeric supported addresses/ranges")
    }
  }
}

///|
test "scope handles disjoint sorted range boundaries" {
  let scope = @mscan.Scope::parse([
    "192.0.2.0/25", "192.0.2.129/32", "198.51.100.0/24",
  ])
  assert_true(scope.contains("192.0.2.0"))
  assert_true(scope.contains("192.0.2.127"))
  assert_false(scope.contains("192.0.2.128"))
  assert_true(scope.contains("192.0.2.129"))
  assert_false(scope.contains("192.0.2.130"))
  assert_false(scope.contains("198.51.99.255"))
  assert_true(scope.contains("198.51.100.0"))
  assert_true(scope.contains("198.51.100.255"))
  assert_false(scope.contains("198.51.101.0"))
}

///|
async test "scan refuses out-of-scope numeric destinations before reporting" {
  for host in ["192.0.2.1", "::ffff:192.0.2.1"] {
    try
      @mscan.scan(@mscan.TargetPlan::parse([host]), [80], on_result=_ => {
        fail("must not scan out of scope")
      })
    catch {
      @mscan.InputError(_) => ()
      err => raise err
    } noraise {
      _ => fail("expected scope rejection")
    }
  }
}

///|
async test "resolved hostname must match numeric scope" {
  try
    @mscan.scan(
      @mscan.TargetPlan::parse(["localhost"]),
      [80],
      scope=@mscan.Scope::parse(["192.0.2.0/24"]),
      on_result=_ => {
        fail("must not connect to a resolved address outside scope")
      },
    )
  catch {
    @mscan.InputError(_) => ()
    err => raise err
  } noraise {
    _ => fail("expected resolved destination rejection")
  }
}

///|
async test "host and attempt budgets reject before connecting" {
  try
    @mscan.scan(@mscan.TargetPlan::parse(["127.0.0.0/8"]), [80], on_result=_ => {
      fail("must not exceed host budget")
    })
  catch {
    @mscan.InputError(_) => ()
    err => raise err
  } noraise {
    _ => fail("expected host budget rejection")
  }
  try
    @mscan.scan(
      @mscan.TargetPlan::parse(["127.0.0.1"]),
      [80, 443],
      retries=1,
      max_attempts=3,
      on_result=_ => fail("must not exceed attempt budget"),
    )
  catch {
    @mscan.InputError(_) => ()
    err => raise err
  } noraise {
    _ => fail("expected attempt budget rejection")
  }
}

///|
async test "mapped IPv6 cannot bypass IPv4 exclusions" {
  let summary = @mscan.scan(
    @mscan.TargetPlan::parse(["::ffff:127.0.0.1"], exclude=["127.0.0.0/8"]),
    [80],
    on_result=_ => fail("excluded address must not be scanned"),
  )
  assert_eq(summary.completed, 0)
}
