///|
fn nmap_args(address : String, ports : ArrayView[Int32]) -> Array[String] {
  let list = ports.map(p => p.to_string()).join(",")
  let args = ["-sT", "-sV", "-Pn", "-n", "-p", list]
  if address.has_prefix("[") {
    args.push("-6")
    args.push(address.trim(chars="[]").to_owned())
  } else {
    args.push(address)
  }
  args
}
