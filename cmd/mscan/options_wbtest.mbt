///|
test "options parse targets and resource controls" {
  let options = parse_args([
    "-a", "localhost,::1", "-p", "80-90", "--rate", "50", "--all", "--format", "jsonl",
  ])
  assert_eq(options.targets, ["localhost", "::1"])
  assert_eq(options.ports, "80-90")
  assert_eq(options.rate, 50)
  assert_true(options.all)
  assert_eq(options.format, "jsonl")
  for
    args in [
      ["--rate", "1001"],
      ["--rate", "0"],
      ["--checks"],
      ["--rules", "rules.json"],
      ["--max-hosts", "0"],
      ["--max-attempts", "0"],
      ["-c", "0"],
      ["-t", "0"],
      ["-p"],
      ["--unknown", "x"],
      ["--format", "xml"],
    ] {
    try parse_args(args) catch {
      @scanner.InputError(_) => ()
    } noraise {
      _ => fail("expected invalid options")
    }
  }
}

///|
test "options accept --flag=value and attached short values" {
  let options = parse_args([
    "--target=localhost,::1", "-p80-81", "-c4", "-t500", "--rate=50", "--format=jsonl",
    "--all", "--probe=http", "--checks", "-oout.jsonl", "--deadline=2000",
  ])
  assert_eq(options.targets, ["localhost", "::1"])
  assert_eq(options.ports, "80-81")
  assert_eq(options.concurrency, 4)
  assert_eq(options.timeout_ms, 500)
  assert_eq(options.rate, 50)
  assert_eq(options.format, "jsonl")
  assert_true(options.all)
  assert_eq(options.probe, Http)
  assert_true(options.checks)
  assert_eq(options.output, Some("out.jsonl"))
  assert_eq(options.deadline_ms, 2000)
  for args in [["--all=yes"], ["--cert-verify=1"], ["--rate="], ["-p"]] {
    try parse_args(args) catch {
      @scanner.InputError(_) => ()
    } noraise {
      _ => fail("expected invalid option syntax")
    }
  }
}

///|
test "defaults bound traffic and disable active probing" {
  let options = parse_args(["localhost"])
  assert_eq(options.rate, 100)
  assert_eq(options.concurrency, 32)
  assert_eq(options.deadline_ms, 60000)
  assert_eq(options.max_hosts, 256)
  assert_eq(options.max_attempts, 65536)
  assert_eq(options.probe, Disabled)
}

///|
test "audit policy records canonical probe and effective scan settings" {
  let policy = parse_args([
    "localhost", "--probe=http", "--timeout=500", "--probe-timeout=700", "--max-probe-bytes=2048",
    "--checks", "--retries=2", "--retry-delay=25",
  ]).policy()
  assert_true(
    policy
    is {
      "probe": String("http"),
      "timeout_ms": Number(500, ..),
      "probe_timeout_ms": Number(700, ..),
      "max_probe_bytes": Number(2048, ..),
      "retries": Number(2, ..),
      "retry_delay_ms": Number(25, ..),
      "checks": True,
      "detector_timeout_ms": Number(100, ..),
      "max_findings": Number(32, ..),
      ..
    },
  )
}

///|
test "Nmap port lists are sorted and deduplicated" {
  assert_eq(sorted_unique_ports([443, 80, 443, 80]), [80, 443])
}

///|
test "Nmap uses explicit argument boundaries and IPv6 mode" {
  assert_eq(nmap_args("127.0.0.1", [80, 443]), [
    "-sT", "-sV", "-Pn", "-n", "-p", "80,443", "--max-rate", "100", "--max-retries",
    "0", "--host-timeout", "60000ms", "--version-light", "127.0.0.1",
  ])
  assert_eq(nmap_args("[::1]", [80]), [
    "-sT", "-sV", "-Pn", "-n", "-p", "80", "--max-rate", "100", "--max-retries",
    "0", "--host-timeout", "60000ms", "--version-light", "-6", "::1",
  ])
}

///|
test "excluded ports filtering handles the full port range" {
  assert_eq(filter_excluded_ports([1, 2, 65535], Some("1-2")), [65535])
  assert_eq(
    filter_excluded_ports(@scanner.parse_ports("1-65535"), Some("1-65534")),
    [65535],
  )
  assert_eq(filter_excluded_ports([80, 443], None), [80, 443])
}

///|
test "progress defaults on, zero disables and help is grouped" {
  assert_eq(parse_args(["localhost"]).progress_ms, 1000)
  assert_eq(parse_args(["localhost", "--progress", "0"]).progress_ms, 0)
  for
    section in [
      "Usage:", "Targets:", "Scan control:", "Service discovery:", "Detection:",
      "Output:", "Safety and budgets:", "Examples:",
    ] {
    assert_true(help.contains(section), msg=section)
  }
  try parse_args(["localhost", "--checks"]) catch {
    @scanner.InputError(message) =>
      assert_true(message.contains("auto, banner, http or https"), msg=message)
  } noraise {
    _ => fail("expected --checks without --probe to fail")
  }
}
