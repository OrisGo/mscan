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
