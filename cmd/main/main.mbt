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
      run(parse_args(args[1:]))
    } catch {
      @mscan.InputError(message) => {
        @stdio.stderr.text.write("mscan: \{message}\nUse --help for usage.\n")
        2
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
  let file = match options.output {
    None => None
    Some(path) => Some(@fs.open(path, mode=WriteOnly, create_mode=CreateNew))
  }
  defer (if file is Some(file) { file.close() })
  let summary = @mscan.scan(
    plan,
    ports,
    concurrency=options.concurrency,
    timeout_ms=options.timeout_ms,
    rate=options.rate,
    probe=options.probe,
    probe_timeout_ms=options.probe_timeout_ms,
    max_probe_bytes=options.max_probe_bytes,
    on_result=result => {
      if options.all || result.state == Open {
        let line = (if options.format == "jsonl" {
            result.to_json().stringify()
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
  if summary.failed > 0 {
    1
  } else {
    0
  }
}
