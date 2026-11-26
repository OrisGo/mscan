///|
priv struct Options {
  targets : Array[String]
  files : Array[String]
  exclude : Array[String]
  mut ports : String
  mut exclude_ports : String?
  mut concurrency : Int32
  mut timeout_ms : Int32
  mut rate : Int32
  mut format : String
  mut output : String?
  mut all : Bool
  mut probe : @mscan.ProbeMode
  mut probe_timeout_ms : Int32
  mut max_probe_bytes : Int32
}

///|
fn number(
  text : String,
  flag : String,
  min : Int32,
  max : Int32,
) -> Int32 raise @mscan.InputError {
  let mut value = 0
  guard !text.is_empty() else {
    raise @mscan.InputError("missing value for \{flag}")
  }
  for c in text {
    guard c is ('0'..<='9') else {
      raise @mscan.InputError("\{flag} requires a decimal integer")
    }
    let digit = c.to_int() - 48
    guard value <= (max - digit) / 10 && digit <= max else {
      raise @mscan.InputError("\{flag} must be in \{min}..\{max}")
    }
    value = value * 10 + digit
  }
  guard value >= min else {
    raise @mscan.InputError("\{flag} must be in \{min}..\{max}")
  }
  value
}

///|
fn parse_args(args : ArrayView[String]) -> Options raise @mscan.InputError {
  let options : Options = {
    targets: [],
    files: [],
    exclude: [],
    ports: "22,80,443,445,3389,8080",
    exclude_ports: None,
    concurrency: 256,
    timeout_ms: 1000,
    rate: 0,
    format: "text",
    output: None,
    all: false,
    probe: Disabled,
    probe_timeout_ms: 1500,
    max_probe_bytes: 16384,
  }
  let mut index = 0
  while index < args.length() {
    let flag = args[index]
    index += 1
    if flag == "--all" {
      options.all = true
      continue
    }
    if !flag.has_prefix("-") {
      options.targets.push(flag)
      continue
    }
    guard index < args.length() else {
      raise @mscan.InputError("missing value for \{flag}")
    }
    let value = args[index]
    index += 1
    match flag {
      "-a" | "--target" =>
        for host in value.split(",") {
          options.targets.push(host.to_owned())
        }
      "-f" | "--targets-file" => options.files.push(value)
      "-p" | "--ports" => options.ports = value
      "--exclude" =>
        for host in value.split(",") {
          options.exclude.push(host.to_owned())
        }
      "--exclude-ports" => options.exclude_ports = Some(value)
      "-c" | "--concurrency" =>
        options.concurrency = number(value, flag, 1, 65536)
      "-t" | "--timeout" =>
        options.timeout_ms = number(value, flag, 1, 2147483647)
      "--rate" => options.rate = number(value, flag, 0, 1000)
      "--probe" =>
        options.probe = match value {
          "auto" => Auto
          "banner" => Banner
          "http" => Http
          "https" => Https
          _ =>
            raise @mscan.InputError(
              "--probe must be auto, banner, http or https",
            )
        }
      "--probe-timeout" =>
        options.probe_timeout_ms = number(value, flag, 1, 2147483647)
      "--max-probe-bytes" =>
        options.max_probe_bytes = number(value, flag, 1, 1048576)
      "--format" => {
        guard value == "text" || value == "jsonl" else {
          raise @mscan.InputError("--format must be text or jsonl")
        }
        options.format = value
      }
      "-o" | "--output" => options.output = Some(value)
      _ => raise @mscan.InputError("unknown option: \{flag}")
    }
  }
  options
}

///|
let help : String =
  #|mscan — native TCP port scanner
  #|
  #|Usage: mscan [targets...] [options]
  #|  -a, --target IP,HOST,CIDR     Add targets (repeatable; IPv4 CIDR, IPv6 literals)
  #|  -f, --targets-file PATH      Add targets, one per line (# comments allowed)
  #|  -p, --ports LIST             Ports/ranges (default: 22,80,443,445,3389,8080)
  #|      --exclude TARGETS        Exclude hosts/IPs/CIDRs (repeatable)
  #|      --exclude-ports LIST     Exclude ports/ranges
  #|  -c, --concurrency N          Worker limit (default: 256; 1..65536)
  #|  -t, --timeout MS             Connect/DNS timeout (default: 1000)
  #|      --rate N                 Connection starts/sec (0=unlimited; max 1000)
  #|      --all                    Emit all states (default: open ports only)
  #|      --probe MODE             auto|banner|http|https (default: disabled)
  #|      --probe-timeout MS       Total probe time per connection (default: 1500)
  #|      --max-probe-bytes N       Response cap (default: 16384; max 1048576)
  #|      --format text|jsonl       Result format (default: text)
  #|  -o, --output PATH            Also write to a new file (existing files refused)
  #|  -h, --help                   Show help
  #|      --version                Show version
  #|
  #|Hostnames resolve to one IP. CIDRs include network/broadcast addresses.
  #|Summary goes to stderr. Ctrl-C stops workers and closes resources.
  #|Exit: 0=completed, 1=scan/IO error, 2=invalid arguments, 130=cancelled.
