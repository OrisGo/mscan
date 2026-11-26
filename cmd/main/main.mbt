///|
fn init {
  @signal.set_global_cancellation_signals([SIGINT, SIGTERM])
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
      if args.length() == 2 && args[1] == "--version" {
        @stdio.stdout.text.write("mscan 0.1.0\n")
        return 0
      }
      let options = parse_args(args[1:])
      if options.deadline_ms > 0 {
        @async.with_timeout(options.deadline_ms, () => run(options))
      } else {
        run(options)
      }
    } catch {
      @mscan.InputError(message) => {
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
async fn run(options : Options) -> Int32 {
  let targets = options.targets.copy()
  for path in options.files {
    let file = @fs.open(path, mode=ReadOnly)
    defer file.close()
    while file.text.read_line() is Some(line) {
      let value = line.split("#").next().unwrap().trim()
      if !value.is_empty() {
        targets.push(value.to_owned())
      }
    }
  }
  guard !targets.is_empty() else {
    raise @mscan.InputError("provide at least one target")
  }
  let plan = @mscan.TargetPlan::parse(targets, exclude=options.exclude)
  let excluded = match options.exclude_ports {
    None => []
    Some(value) => @mscan.parse_ports(value)
  }
  let ports = @mscan.parse_ports(options.ports).filter(p => {
    !excluded.contains(p)
  })
  guard !ports.is_empty() else {
    raise @mscan.InputError("all ports are excluded")
  }
  let detectors : Array[&@mscan.Detector] = []
  if options.checks {
    detectors.push(@mscan.InventoryDetector::new())
  }
  if options.rules is Some(path) {
    detectors.push(@mscan.RuleSet::parse(read_rules(path)))
  }
  let file = match options.output {
    None => None
    Some(path) => Some(@fs.open(path, mode=WriteOnly, create_mode=CreateNew))
  }
  defer (if file is Some(file) { file.close() })
  if options.format == "csv" {
    let header = @mscan.csv_header + "\n"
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
  let summary = @mscan.scan(
    plan,
    ports,
    concurrency=options.concurrency,
    timeout_ms=options.timeout_ms,
    rate=options.rate,
    probe=if !detectors.is_empty() && options.probe == Disabled {
      Auto
    } else {
      options.probe
    },
    probe_timeout_ms=options.probe_timeout_ms,
    max_probe_bytes=options.max_probe_bytes,
    retries=options.retries,
    retry_delay_ms=options.retry_delay_ms,
    on_result=result => {
      let result = if result.state == Open && !detectors.is_empty() {
        result.with_detection(
          @mscan.detect(
            result,
            detectors,
            timeout_ms=options.detector_timeout_ms,
            max_findings=options.max_findings,
          ),
        )
      } else {
        result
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
  @stdio.stderr.text.write(
    "completed=\{summary.completed} open=\{summary.open} closed=\{summary.closed} timed_out=\{summary.timed_out} failed=\{summary.failed}\n",
  )
  if options.nmap is Some(program) {
    for address, ports in discovered {
      // Bound argv size on systems with per-argument length limits.
      for start = 0; start < ports.length(); start = start + 1000 {
        ignore(
          @process.run(
            program,
            nmap_args(
              address,
              ports[start:Int32::min(start + 1000, ports.length())],
            ),
            stdout=Stderr,
            stderr=Stderr,
          ),
        )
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
async fn read_rules(path : String) -> String {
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
    raise @mscan.InputError("rule file exceeds 1 MiB")
  }
  @utf8.decode(Bytes::from_array(buffer[:used].to_owned())) catch {
    _ => raise @mscan.InputError("rule file must be UTF-8")
  }
}
