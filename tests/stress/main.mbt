///|
async fn fd_count() -> Json {
  if @async.platform is Linux {
    Json::number(@fs.readdir("/proc/self/fd").length().to_double())
  } else {
    Json::null()
  }
}

///|
async fn main {
  let rounds = match @env.get_env_var("MSCAN_STRESS_ROUNDS") {
    Some(text) => @string.parse_int(text)
    None => 500
  }
  guard rounds > 0 && rounds <= 100000 else {
    raise Failure("stress rounds must be in 1..100000")
  }
  let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let ports = [server.local_addr().port.to_int()]
  let targets = @mscan.TargetPlan::parse(["127.0.0.1"])
  let mut accepted = 0
  let mut closed = 0
  let mut baseline = Json::null()
  let mut final_count = Json::null()
  let start = @async.now()
  @async.with_timeout(300000, () => {
    @async.with_task_group(group => {
      group.spawn_bg(() => {
        server.run_forever(client => {
          accepted += 1
          while client.read() is Some(_) {
            ()
          }
          closed += 1
        })
      })
      // Warm the IO runtime before taking a descriptor baseline.
      for _ in 0..<20 {
        ignore(@mscan.scan(targets, ports, concurrency=2, on_result=_ => ()))
      }
      @async.sleep(20)
      baseline = fd_count()
      for index in 0..<rounds {
        let summary = @mscan.scan(targets, ports, concurrency=2, on_result=_ => {
          ()
        })
        assert_eq(summary.open, 1)
        if index % 10 == 0 {
          assert_true(
            @async.with_timeout_opt(5, () => {
              @mscan.scan(
                targets,
                ports,
                concurrency=2,
                probe=Banner,
                probe_timeout_ms=10000,
                on_result=_ => {
                  fail("cancelled probe must not report completion")
                },
              )
            })
            is None,
          )
        }
      }
      @async.with_timeout(2000, () => {
        while accepted != closed {
          @async.sleep(5)
        }
      })
      final_count = fd_count()
      if baseline is Number(before, ..) && final_count is Number(after, ..) {
        assert_true(after <= before + 4)
      }
      group.return_immediately()
    })
  })
  let platform = if @async.platform is Linux {
    "linux"
  } else if @async.platform is MacOS {
    "macos"
  } else {
    "windows"
  }
  let report : Json = {
    "platform": platform,
    "rounds": rounds,
    "accepted": accepted,
    "peer_eof": closed,
    "fd_baseline": baseline,
    "fd_final": final_count,
    "elapsed_ms": Json::number((@async.now() - start).to_double()),
  }
  println(report.stringify())
}
