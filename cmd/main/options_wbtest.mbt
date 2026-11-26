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
      ["-c", "0"],
      ["-t", "0"],
      ["-p"],
      ["--unknown", "x"],
      ["--format", "xml"],
    ] {
    try parse_args(args) catch {
      @mscan.InputError(_) => ()
    } noraise {
      _ => fail("expected invalid options")
    }
  }
}

///|
test "Nmap uses explicit argument boundaries and IPv6 mode" {
  assert_eq(nmap_args("127.0.0.1", [80, 443]), [
    "-sT", "-sV", "-Pn", "-n", "-p", "80,443", "127.0.0.1",
  ])
  assert_eq(nmap_args("[::1]", [80]), [
    "-sT", "-sV", "-Pn", "-n", "-p", "80", "-6", "::1",
  ])
}
