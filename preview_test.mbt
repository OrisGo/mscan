///|
test "preview counts merged ranges, exclusions, ports and retries without expansion" {
  let plan = @mscan.TargetPlan::parse(
    ["127.0.0.0/30", "127.0.0.1", "example.invalid"],
    exclude=["127.0.0.2"],
  )
  let preview = plan.preview([80, 443], retries=1)
  assert_eq(preview.hosts, 4)
  assert_eq(preview.worst_case_attempts, 16)
  assert_eq(preview.dns_pending, ["example.invalid"])
  assert_eq(preview.targets.length(), 3)
  try @mscan.TargetPlan::parse(["0.0.0.0/0"]).preview([80]) catch {
    @mscan.InputError(_) => ()
  } noraise {
    _ => fail("invalid scope must also fail in preview")
  }
}

///|
test "preview omits mapped addresses covered by IPv4 exclusions" {
  let plan = @mscan.TargetPlan::parse(
    ["::ffff:127.0.0.1", "::ffff:c000:201", "::1"],
    exclude=["127.0.0.0/8", "192.0.2.1"],
  )
  let preview = plan.preview([80, 443], retries=1, max_hosts=1, max_attempts=4)
  assert_eq(plan.hosts().collect(), ["[::1]"])
  assert_eq(preview.hosts, 1)
  assert_eq(preview.worst_case_attempts, 4)
  assert_eq(preview.targets, ["[::1]"])
  assert_true(preview.dns_pending.is_empty())
}
