///|
// Test-only executable: confirms argument boundaries and stdout redirection.
fn main {
  let args = @env.args()
  if args.length() != 8 ||
    args[1] != "-sT" ||
    args[2] != "-sV" ||
    args[3] != "-Pn" ||
    args[4] != "-n" ||
    args[5] != "-p" ||
    args[7] != "127.0.0.1" {
    @env.exit(3)
  }
  println("nmap-fixture ports=\{args[6]}")
}
