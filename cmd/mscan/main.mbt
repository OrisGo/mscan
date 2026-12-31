///|
fn init {
  @signal.set_global_cancellation_signals(
    if @async.platform is Windows {
      [SIGINT, SIGBREAK]
    } else {
      [SIGINT, SIGTERM]
    },
  )
}

///|
async fn main {
  let outcome = @async.handle_cancellation(() => {
    try {
      let args = @env.args()
      if args.length() == 1 || args.iter().any(a => a == "--help" || a == "-h") {
        @stdio.stdout.text.write(help + "\n")
        return 0
      }
      if args.iter().any(a => a == "--version") {
        @stdio.stdout.text.write("mscan \{@scanner.version}\n")
        return 0
      }
      let options = parse_args(args[1:])
      execute(options)
    } catch {
      @scanner.InputError(message) => {
        @stdio.stderr.text.write("mscan: \{message}\nUse --help for usage.\n")
        2
      }
      @async.TimeoutError => {
        @stdio.stderr.text.write(
          "mscan: global deadline exceeded; partial results retained\n",
        )
        124
      }
      err => {
        @stdio.stderr.text.write("mscan: \{err}\n")
        1
      }
    }
  })
  match outcome {
    Some(code) => if code != 0 { @env.exit(code) }
    None => @env.exit(130)
  }
}

///|
async fn run(options : Options, audit : Audit) -> Int32 {
  let targets = options.targets.copy()
  for path in options.files {
    for line in read_bounded_text(path, "target").split("\n") {
      let value = line.split("#").next().unwrap().trim()
      if !value.is_empty() {
        targets.push(value.to_owned())
        guard targets.length() <= 4096 else {
          raise @scanner.InputError("target files exceed 4096 entries")
        }
      }
    }
  }
  guard !targets.is_empty() else {
    raise @scanner.InputError("provide at least one target")
  }
  let plan = @scanner.TargetPlan::parse(targets, exclude=options.exclude)
  let scope = match options.scope_file {
    None => @scanner.Scope::loopback()
    Some(path) => {
      let entries = []
      for line in read_bounded_text(path, "scope").split("\n") {
        let value = line.split("#").next().unwrap().trim()
        if !value.is_empty() {
          entries.push(value.to_owned())
        }
      }
      @scanner.Scope::parse(entries)
    }
  }
  let ports = filter_excluded_ports(
    @scanner.parse_ports(options.ports),
    options.exclude_ports,
  )
  guard !ports.is_empty() else {
    raise @scanner.InputError("all ports are excluded")
  }
  let preview = plan.preview(
    ports,
    scope~,
    retries=options.retries,
    max_hosts=options.max_hosts,
    max_attempts=options.max_attempts,
  )
  audit.write("plan", preview.to_json())
  if options.dry_run {
    let record : Json = {
      "schema_version": 1,
      "task_id": audit.id,
      "policy": options.policy(),
      "plan": preview.to_json(),
      "dns_resolved": false,
    }
    @stdio.stdout.text.write(record.stringify() + "\n")
    return 0
  }
  let detectors : Array[&@scanner.Detector] = []
  if options.checks {
    detectors.push(@scanner.InventoryDetector::new())
  }
  if options.rules is Some(path) {
    detectors.push(@scanner.RuleSet::parse(read_bounded_text(path, "rule")))
  }
  let file = match options.output {
    None => None
    Some(path) => Some(@fs.open(path, mode=WriteOnly, create_mode=CreateNew))
  }
  defer (if file is Some(file) { file.close() })
  if options.format == "csv" {
    let header = @scanner.csv_header + "\n"
    if file is Some(file) {
      file.text.write(header)
    }
    @stdio.stdout.text.write(header)
  }
  let discovered : Map[String, Array[Int32]] = Map([])
  let mut completed = 0L
  let mut open = 0L
  let started = @async.now()
  let mut last_progress = started
  @stdio.stderr.text.write(
    "policy rate=\{options.rate} concurrency=\{options.concurrency} max_hosts=\{options.max_hosts} max_attempts=\{options.max_attempts} deadline_ms=\{options.deadline_ms}\n",
  )
  let summary = @scanner.scan(
    plan,
    ports,
    concurrency=options.concurrency,
    timeout_ms=options.timeout_ms,
    rate=options.rate,
    probe=options.probe,
    scope~,
    max_hosts=options.max_hosts,
    max_attempts=options.max_attempts,
    deadline_ms=options.deadline_ms,
    cert_verify=options.cert_verify,
    cert_ca_file?=options.cert_ca_file,
    openssl=options.openssl,
    probe_timeout_ms=options.probe_timeout_ms,
    max_probe_bytes=options.max_probe_bytes,
    retries=options.retries,
    retry_delay_ms=options.retry_delay_ms,
    on_result=result => {
      let result = if result.state == Open && !detectors.is_empty() {
        result.with_detection(
          @scanner.detect(
            result,
            detectors,
            timeout_ms=options.detector_timeout_ms,
            max_findings=options.max_findings,
          ),
        )
      } else {
        result
      }
      if audit.enabled() {
        audit.write("result", result.to_json())
      }
      completed += 1
      if result.state == Open {
        open += 1
        if options.nmap is Some(_) {
          match discovered.get(result.address) {
            Some(ports) => ports.push(result.port)
            None => discovered[result.address] = [result.port]
          }
        }
      }
      if options.progress_ms > 0 &&
        @async.now() - last_progress >= options.progress_ms.to_int64() {
        @stdio.stderr.text.write(
          "progress completed=\{completed} open=\{open} elapsed_ms=\{@async.now() - started}\n",
        )
        last_progress = @async.now()
      }
      if options.all || result.state == Open {
        let line = (if options.format == "jsonl" {
            result.to_json().stringify()
          } else if options.format == "csv" {
            result.to_csv()
          } else {
            result.to_text()
          }) +
          "\n"
        if file is Some(file) {
          file.text.write(line)
        }
        @stdio.stdout.text.write(line)
      }
    },
  )
  let summary_line = StringBuilder()
  summary_line.write_string(
    "completed=\{summary.completed} open=\{summary.open}",
  )
  if summary.closed > 0 {
    summary_line.write_string(" closed=\{summary.closed}")
  }
  if summary.timed_out > 0 {
    summary_line.write_string(" timed_out=\{summary.timed_out}")
  }
  if summary.failed > 0 {
    summary_line.write_string(" failed=\{summary.failed}")
  }
  summary_line.write_string(" elapsed_ms=\{@async.now() - started}\n")
  @stdio.stderr.text.write(summary_line.to_string())
  if summary.open == 0 {
    @stdio.stderr.text.write(
      if options.all {
        "no open ports found\n"
      } else {
        "no open ports found; use --all to include closed, timed_out and failed results\n"
      },
    )
  }
  audit.write("summary", {
    "completed": Json::number(summary.completed.to_double()),
    "open": Json::number(summary.open.to_double()),
    "closed": Json::number(summary.closed.to_double()),
    "timed_out": Json::number(summary.timed_out.to_double()),
    "failed": Json::number(summary.failed.to_double()),
  })
  if options.nmap is Some(program) {
    if discovered.is_empty() {
      @stdio.stderr.text.write("nmap skipped: no open ports discovered\n")
    } else {
      for address, ports in discovered {
        let ports = sorted_unique_ports(ports)
        // Bound argv size on systems with per-argument length limits.
        for start = 0; start < ports.length(); start = start + 1000 {
          audit.write("nmap_started", {
            "address": address,
            "ports": ports[start:Int32::min(start + 1000, ports.length())],
          })
          ignore(
            @process.run(
              program,
              nmap_args(
                address,
                ports[start:Int32::min(start + 1000, ports.length())],
                rate=options.rate,
                deadline_ms=options.deadline_ms,
              ),
              stdout=Stderr,
              stderr=Stderr,
              cancel_handler=@process.hard_cancel(),
              accepted_exit_code=code => code == 0,
            ),
          )
        }
      }
    }
  }
  if summary.failed > 0 {
    1
  } else {
    0
  }
}

///|
fn filter_excluded_ports(
  ports : Array[Int32],
  excluded_text : String?,
) -> Array[Int32] raise @scanner.InputError {
  let excluded = FixedArray::make(65536, false)
  if excluded_text is Some(value) {
    for port in @scanner.parse_ports(value) {
      excluded[port] = true
    }
  }
  ports.filter(port => !excluded[port])
}

///|
async fn read_bounded_text(path : String, kind : String) -> String {
  let file = @fs.open(path, mode=ReadOnly)
  defer file.close()
  let buffer = FixedArray::make(1048577, b'\x00')
  let mut used = 0
  while used < buffer.length() {
    let count = file.read_into(buffer.mut_view(start=used))
    if count == 0 {
      break
    }
    used += count
  }
  guard used <= 1048576 else {
    raise @scanner.InputError("\{kind} file exceeds 1 MiB")
  }
  @utf8.decode(Bytes::from_array(buffer[:used].to_owned())) catch {
    _ => raise @scanner.InputError("\{kind} file must be UTF-8")
  }
}
