///|
// Test-only executable: confirms argument boundaries and stdout redirection.
async fn main {
  if @env.get_env_var("MSCAN_TEST_NMAP_FAIL") is Some("1") {
    @env.exit(3)
  }
  let args = @env.args()
  if args.length() != 15 ||
    args[1] != "-sT" ||
    args[2] != "-sV" ||
    args[3] != "-Pn" ||
    args[4] != "-n" ||
    args[5] != "-p" ||
    args[14] != "127.0.0.1" ||
    args[7] != "--max-rate" ||
    args[8] != "100" ||
    args[9] != "--max-retries" ||
    args[10] != "0" ||
    args[11] != "--host-timeout" ||
    !args[12].has_suffix("ms") ||
    args[13] != "--version-light" {
    @env.exit(3)
  }
  @stdio.stdout.text.write("nmap-fixture ports=\{args[6]}\n")
  if @env.get_env_var("MSCAN_TEST_NMAP_HANG") is Some("1") {
    @async.sleep(10000)
  }
}
