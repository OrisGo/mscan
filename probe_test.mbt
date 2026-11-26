///|
async test "SSH banner identification uses evidence on a random port" {
  let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let records : Array[@mscan.ScanResult] = []
  @async.with_task_group(group => {
    group.spawn_bg(() => {
      let client = server.accept()
      defer client.close()
      client.write(b"SSH-")
      @async.sleep(2)
      client.write(b"2.0-test_fixture\r\n")
    })
    let summary = @mscan.scan(
      @mscan.TargetPlan::parse(["127.0.0.1"]),
      [server.local_addr().port.to_int()],
      probe=Banner,
      on_result=r => records.push(r),
    )
    assert_eq(summary.open, 1)
  })
  assert_true(records[0].service is Some({ protocol: "ssh", .. }))
  assert_true(records[0].probe_error is None)
}

///|
async test "HTTP collection stops at byte limit" {
  let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  @async.with_task_group(group => {
    group.spawn_bg(() => {
      let client = server.accept()
      defer client.close()
      ignore(client.read())
      client.write(
        b"HTTP/1.0 200 OK\r\n\r\nabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz",
      )
    })
    ignore(
      @mscan.scan(
        @mscan.TargetPlan::parse(["127.0.0.1"]),
        [server.local_addr().port.to_int()],
        probe=Http,
        max_probe_bytes=32,
        on_result=r => assert_true(r.service is Some({ truncated: true, .. })),
      ),
    )
  })
}

///|
async test "HTTP evidence includes title and headers without redirecting" {
  let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let records : Array[@mscan.ScanResult] = []
  @async.with_task_group(group => {
    group.spawn_bg(() => {
      let client = server.accept()
      defer client.close()
      ignore(client.read())
      client.write(b"HTTP/1.0 200 OK\r\nServer: fixture\r\n\r\n<TITLE>Hello ")
      @async.sleep(2)
      client.write(b"MoonBit</TITLE>")
    })
    ignore(
      @mscan.scan(
        @mscan.TargetPlan::parse(["127.0.0.1"]),
        [server.local_addr().port.to_int()],
        probe=Http,
        on_result=r => records.push(r),
      ),
    )
  })
  assert_true(
    records[0].service
    is Some(
      {
        protocol: "http",
        http_status: Some(200),
        title: Some("Hello MoonBit"),
        server: Some("fixture"),
        ..
      },
    ),
  )
}

///|
async test "silent open port remains open when probing times out" {
  let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  @async.with_task_group(group => {
    group.spawn_bg(() => {
      let client = server.accept()
      defer client.close()
      @async.sleep(10000)
    })
    let summary = @mscan.scan(
      @mscan.TargetPlan::parse(["127.0.0.1"]),
      [server.local_addr().port.to_int()],
      probe=Banner,
      probe_timeout_ms=20,
      on_result=r => {
        assert_eq(r.state, Open)
        assert_true(r.probe_error is Some(_))
      },
    )
    assert_eq(summary.open, 1)
    group.return_immediately()
  })
}
