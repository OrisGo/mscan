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
  mut probe : @scanner.ProbeMode
  mut probe_timeout_ms : Int32
  mut max_probe_bytes : Int32
  mut retries : Int32
  mut retry_delay_ms : Int32
  mut deadline_ms : Int32
  mut progress_ms : Int32
  mut nmap : String?
  mut checks : Bool
  mut rules : String?
  mut detector_timeout_ms : Int32
  mut max_findings : Int32
  mut scope_file : String?
  mut max_hosts : Int32
  mut max_attempts : Int32
  mut dry_run : Bool
  mut audit_path : String?
  mut cert_verify : Bool
  mut cert_ca_file : String?
  mut openssl : String
}

///|
fn number(
  text : String,
  flag : String,
  min : Int32,
  max : Int32,
) -> Int32 raise @scanner.InputError {
  let mut value = 0
  guard !text.is_empty() else {
    raise @scanner.InputError("missing value for \{flag}")
  }
  for c in text {
    guard c is ('0'..<='9') else {
      raise @scanner.InputError("\{flag} requires a decimal integer")
    }
    let digit = c.to_int() - 48
    guard value <= (max - digit) / 10 && digit <= max else {
      raise @scanner.InputError("\{flag} must be in \{min}..\{max}")
    }
    value = value * 10 + digit
  }
  guard value >= min else {
    raise @scanner.InputError("\{flag} must be in \{min}..\{max}")
  }
  value
}

///|
fn split_option(flag : String) -> (String, String?) {
  if flag.has_prefix("--") {
    match flag.split_once("=") {
      Some((name, value)) => (name.to_owned(), Some(value.to_owned()))
      None => (flag, None)
    }
  } else if flag.length() > 2 &&
    flag.has_prefix("-") &&
    (
      flag.has_prefix("-a") ||
      flag.has_prefix("-f") ||
      flag.has_prefix("-p") ||
      flag.has_prefix("-c") ||
      flag.has_prefix("-t") ||
      flag.has_prefix("-o")
    ) {
    (flag[:2].to_owned(), Some(flag[2:].to_owned()))
  } else {
    (flag, None)
  }
}

///|
fn parse_args(args : ArrayView[String]) -> Options raise @scanner.InputError {
  let options : Options = {
    targets: [],
    files: [],
    exclude: [],
    ports: "22,80,443,445,3389,8080",
    exclude_ports: None,
    concurrency: 32,
    timeout_ms: 1000,
    rate: 100,
    format: "text",
    output: None,
    all: false,
    probe: Disabled,
    probe_timeout_ms: 1500,
    max_probe_bytes: 16384,
    retries: 0,
    retry_delay_ms: 100,
    deadline_ms: 60000,
    progress_ms: 1000,
    nmap: None,
    checks: false,
    rules: None,
    detector_timeout_ms: 100,
    max_findings: 32,
    scope_file: None,
    max_hosts: 256,
    max_attempts: 65536,
    dry_run: false,
    audit_path: None,
    cert_verify: false,
    cert_ca_file: None,
    openssl: "openssl",
  }
  let mut index = 0
  while index < args.length() {
    let raw_flag = args[index]
    index += 1
    let (flag, inline) = split_option(raw_flag)
    if flag == "--cert-verify" {
      guard inline is None else {
        raise @scanner.InputError("\{flag} does not take a value")
      }
      options.cert_verify = true
      continue
    }
    if flag == "--dry-run" {
      guard inline is None else {
        raise @scanner.InputError("\{flag} does not take a value")
      }
      options.dry_run = true
      continue
    }
    if flag == "--checks" {
      guard inline is None else {
        raise @scanner.InputError("\{flag} does not take a value")
      }
      options.checks = true
      continue
    }
    if flag == "--all" {
      guard inline is None else {
        raise @scanner.InputError("\{flag} does not take a value")
      }
      options.all = true
      continue
    }
    if !flag.has_prefix("-") {
      options.targets.push(flag)
      continue
    }
    let value = match inline {
      Some(value) => value
      None => {
        guard index < args.length() else {
          raise @scanner.InputError("missing value for \{flag}")
        }
        let value = args[index]
        index += 1
        value
      }
    }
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
        options.concurrency = number(value, flag, 1, 1024)
      "-t" | "--timeout" =>
        options.timeout_ms = number(value, flag, 1, 2147483647)
      "--rate" => options.rate = number(value, flag, 1, 1000)
      "--scope" => options.scope_file = Some(value)
      "--audit" => options.audit_path = Some(value)
      "--cert-ca-file" => options.cert_ca_file = Some(value)
      "--openssl" => options.openssl = value
      "--max-hosts" => options.max_hosts = number(value, flag, 1, 2147483647)
      "--max-attempts" =>
        options.max_attempts = number(value, flag, 1, 2147483647)
      "--retries" => options.retries = number(value, flag, 0, 10)
      "--retry-delay" => options.retry_delay_ms = number(value, flag, 0, 60000)
      "--deadline" => options.deadline_ms = number(value, flag, 1, 2147483647)
      "--progress" => options.progress_ms = number(value, flag, 0, 2147483647)
      "--nmap" => options.nmap = Some(value)
      "--rules" => options.rules = Some(value)
      "--detector-timeout" =>
        options.detector_timeout_ms = number(value, flag, 1, 2147483647)
      "--max-findings" => options.max_findings = number(value, flag, 1, 1024)
      "--probe" =>
        options.probe = match value {
          "auto" => Auto
          "banner" => Banner
          "http" => Http
          "https" => Https
          _ =>
            raise @scanner.InputError(
              "--probe must be auto, banner, http or https",
            )
        }
      "--probe-timeout" =>
        options.probe_timeout_ms = number(value, flag, 1, 2147483647)
      "--max-probe-bytes" =>
        options.max_probe_bytes = number(value, flag, 1, 1048576)
      "--format" => {
        guard value == "text" || value == "jsonl" || value == "csv" else {
          raise @scanner.InputError("--format must be text, jsonl or csv")
        }
        options.format = value
      }
      "-o" | "--output" => options.output = Some(value)
      _ => raise @scanner.InputError("unknown option: \{flag}")
    }
  }
  guard (!options.checks && options.rules is None) || options.probe != Disabled else {
    raise @scanner.InputError(
      "--checks/--rules requires an explicit --probe mode (auto, banner, http or https)",
    )
  }
  guard options.cert_ca_file is None || options.cert_verify else {
    raise @scanner.InputError("--cert-ca-file requires --cert-verify")
  }
  options
}

///|
let help : String =
  #|mscan — native TCP port scanner
  #|
  #|Usage:
  #|  mscan [targets...] [options]
  #|
  #|Targets:
  #|  -a, --target IP,HOST,CIDR     Add targets (repeatable; IPv4 CIDR, IPv6 literals)
  #|  -f, --targets-file PATH       Add targets, one per line (# comments allowed)
  #|      --exclude TARGETS         Exclude hosts/IPs/CIDRs (repeatable)
  #|  -p, --ports LIST              Ports/ranges (default: 22,80,443,445,3389,8080)
  #|      --exclude-ports LIST      Exclude ports/ranges
  #|
  #|Scan control:
  #|  -c, --concurrency N           Worker limit (default: 32; 1..1024)
  #|  -t, --timeout MS              Connect/DNS timeout (default: 1000)
  #|      --rate N                  Connection starts/sec (default: 100; 1..1000)
  #|      --retries N               Retry timed-out/failed connections (default 0; max 10)
  #|      --retry-delay MS          Fixed retry delay (default: 100; max 60000)
  #|      --deadline MS             Global deadline including Nmap (default: 60000; exit 124)
  #|      --progress MS             Progress interval to stderr; 0 disables (default: 1000)
  #|      --all                     Emit all states (default: open ports only)
  #|
  #|Service discovery:
  #|      --probe MODE              auto|banner|http|https (default: disabled)
  #|      --probe-timeout MS        Total probe time per connection (default: 1500)
  #|      --max-probe-bytes N       Response cap (default: 16384; max 1048576)
  #|      --cert-verify             Verify collected leaf offline (OpenSSL trust/name/time)
  #|      --cert-ca-file PATH       Use an explicit PEM trust file with --cert-verify
  #|      --openssl PATH            OpenSSL 3+ executable for certificate metadata
  #|
  #|Detection:
  #|      --checks                  Add evidence-based inventory observations
  #|      --rules PATH              Load schema-v1 JSON fingerprint rules
  #|      --detector-timeout MS     Time budget per detector (default: 100)
  #|      --max-findings N          Result cap per endpoint (default: 32; max 1024)
  #|
  #|Output:
  #|      --format text|jsonl|csv    Result format (default: text)
  #|  -o, --output PATH             Also write to a new file (existing files refused)
  #|      --audit PATH              Write lifecycle and result JSONL to a new audit file
  #|
  #|Safety and budgets:
  #|      --scope PATH              Authorized numeric IP/CIDR allowlist (default: loopback only)
  #|      --max-hosts N             Planned target limit (default: 256)
  #|      --max-attempts N          TCP attempt budget including retries (default: 65536)
  #|      --dry-run                 Validate and print JSON plan without DNS/TCP/Nmap
  #|      --nmap PATH               Run this Nmap executable on discovered open ports
  #|
  #|General:
  #|  -h, --help                    Show help
  #|      --version                 Show version
  #|
  #|Examples:
  #|  mscan 127.0.0.1 -p 1-1024 --all
  #|  mscan 127.0.0.1 -p 8080 --probe http --checks --rules fingerprints/example.json --format jsonl
  #|  mscan -f targets.txt --scope authorized-scope.txt --rate 100 --progress 500
  #|
  #|Hostnames resolve to one IP. CIDRs include network/broadcast addresses.
  #|The default scope allows loopback only; pass --scope FILE for other targets.
  #|Summary goes to stderr. Ctrl-C stops workers and closes resources.
  #|Scan only assets you own or are explicitly authorized to test.
  #|Exit: 0=completed, 1=scan/IO error, 2=invalid arguments, 124=deadline, 130=cancelled.
