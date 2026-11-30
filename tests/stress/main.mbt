///|
async fn fd_count() -> Json {
  if @async.platform is Linux {
    Json::number(@fs.readdir("/proc/self/fd").length().to_double())
  } else {
    Json::null()
  }
}

///|
priv struct Counts {
  mut accepted : Int32
  mut peer_eof : Int32
}

///|
async fn run_batch(
  targets : @mscan.TargetPlan,
  first : Int32,
  end : Int32,
  counts : Counts,
) -> Unit {
  // Use a fresh destination for each batch so repeated connects do not depend
  // on the OS recycling client ports for one endpoint during TIME_WAIT.
  let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let ports = [server.local_addr().port.to_int()]
  for index in first..<end {
    let summary = @mscan.scan(targets, ports, concurrency=2, on_result=result => {
      if result.state != Open {
        fail("round \{index}: \{result.to_json().stringify()}")
      }
    })
    assert_eq(summary.open, 1)
    {
      let peer = server.accept()
      defer peer.close()
      counts.accepted += 1
      assert_true(peer.read() is None)
      counts.peer_eof += 1
    }
    if index >= 0 && index % 10 == 0 {
      @async.with_timeout(10000, () => {
        @async.with_task_group(group => {
          let task = group.spawn(() => {
            ignore(
              @mscan.scan(
                targets,
                ports,
                concurrency=2,
                probe=Http,
                probe_timeout_ms=30000,
                on_result=result => {
                  fail(
                    "round \{index}: cancelled probe reported \{result.to_json().stringify()}",
                  )
                },
              ),
            )
          })
          let peer = server.accept()
          defer peer.close()
          counts.accepted += 1
          // The request proves the probe has started. Withhold its response.
          assert_true(peer.read() is Some(_))
          task.cancel()
          while peer.read() is Some(_) {
            ()
          }
          counts.peer_eof += 1
        })
      })
    }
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
  let targets = @mscan.TargetPlan::parse(["127.0.0.1"])
  let counts : Counts = { accepted: 0, peer_eof: 0, }
  let start = @async.now()
  let (baseline, final_count) = @async.with_timeout(300000, () => {
    run_batch(targets, -20, 0, counts)
    let baseline = fd_count()
    for first = 0; first < rounds; first = first + 512 {
      run_batch(targets, first, (first + 512).min(rounds), counts)
    }
    (baseline, fd_count())
  })
  let expected = 20 + rounds + (rounds + 9) / 10
  assert_eq(counts.accepted, expected)
  assert_eq(counts.peer_eof, expected)
  if baseline is Number(before, ..) && final_count is Number(after, ..) {
    assert_true(after <= before + 4)
  }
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
    "accepted": counts.accepted,
    "peer_eof": counts.peer_eof,
    "fd_baseline": baseline,
    "fd_final": final_count,
    "elapsed_ms": Json::number((@async.now() - start).to_double()),
  }
  println(report.stringify())
}
