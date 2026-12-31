///|
fn sorted_unique_ports(ports : ArrayView[Int32]) -> Array[Int32] {
  let result = ports.to_owned()
  result.sort()
  result.dedup()
  result
}

///|
fn nmap_args(
  address : String,
  ports : ArrayView[Int32],
  rate~ : Int32 = 100,
  deadline_ms~ : Int32 = 60000,
) -> Array[String] {
  let list = ports.map(p => p.to_string()).join(",")
  let args = [
    "-sT",
    "-sV",
    "-Pn",
    "-n",
    "-p",
    list,
    "--max-rate",
    rate.to_string(),
    "--max-retries",
    "0",
    "--host-timeout",
    "\{deadline_ms}ms",
    "--version-light",
  ]
  if address.has_prefix("[") {
    args.push("-6")
    args.push(address.trim(chars="[]").to_owned())
  } else {
    args.push(address)
  }
  args
}
