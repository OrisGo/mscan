///|
priv struct Audit {
  id : String
  file : @fs.File?
  started : Int64
  mut sequence : Int32
}

///|
async fn Audit::start(options : Options) -> Audit {
  guard @env.rand(16) is Some(random) else {
    raise Failure("cannot generate task id")
  }
  let id = StringBuilder()
  for byte in random {
    let hex = "0123456789abcdef"
    id.write_char(hex.get_char(byte.to_int() / 16).unwrap())
    id.write_char(hex.get_char(byte.to_int() % 16).unwrap())
  }
  let file = match options.audit_path {
    None => None
    Some(path) =>
      Some(
        @fs.open(path, mode=WriteOnly, create_mode=CreateNew, permission=0o600),
      )
  }
  let audit : Audit = {
    id: id.to_string(),
    file,
    started: @async.now(),
    sequence: 0,
  }
  errdefer (if file is Some(file) { file.close() })
  audit.write("started", {
    "version": @scanner.version,
    "policy": options.policy(),
    "dry_run": options.dry_run,
    "requested_targets": options.targets,
  })
  audit
}

///|
fn Audit::enabled(self : Audit) -> Bool {
  self.file is Some(_)
}

///|
async fn Audit::write(self : Audit, event : String, data : Json) -> Unit {
  if self.file is Some(file) {
    let record : Json = {
      "schema_version": 1,
      "task_id": self.id,
      "sequence": self.sequence,
      "event": event,
      "unix_ms": self_unix_ms(),
      "elapsed_ms": Json::number((@async.now() - self.started).to_double()),
      "data": data,
    }
    file.text.write(record.stringify() + "\n")
    self.sequence += 1
  }
}

///|
fn self_unix_ms() -> Json {
  Json::number(@env.now().to_double())
}

///|
fn probe_name(mode : @scanner.ProbeMode) -> String {
  match mode {
    Disabled => "disabled"
    Auto => "auto"
    Banner => "banner"
    Http => "http"
    Https => "https"
  }
}

///|
fn Options::policy(self : Options) -> Json {
  {
    "rate": self.rate,
    "concurrency": self.concurrency,
    "timeout_ms": self.timeout_ms,
    "max_hosts": self.max_hosts,
    "max_attempts": self.max_attempts,
    "deadline_ms": self.deadline_ms,
    "retries": self.retries,
    "retry_delay_ms": self.retry_delay_ms,
    "probe": probe_name(self.probe),
    "probe_timeout_ms": self.probe_timeout_ms,
    "max_probe_bytes": self.max_probe_bytes,
    "detector_timeout_ms": self.detector_timeout_ms,
    "max_findings": self.max_findings,
    "checks": self.checks,
    "rules": match self.rules {
      Some(path) => Json::string(path)
      None => Json::null()
    },
    "scope_file": match self.scope_file {
      Some(path) => Json::string(path)
      None => Json::null()
    },
    "nmap_enabled": self.nmap is Some(_),
    "format": self.format,
    "all": self.all,
    "progress_ms": self.progress_ms,
    "certificate_verification": self.cert_verify,
    "certificate_trust_file": match self.cert_ca_file {
      Some(path) => Json::string(path)
      None => Json::null()
    },
    "openssl": self.openssl,
  }
}

///|
async fn execute(options : Options) -> Int32 {
  let audit = Audit::start(options)
  defer (if audit.file is Some(file) { file.close() })
  let outcome = @async.handle_cancellation(() => {
    try {
      let code = @async.with_timeout(options.deadline_ms, () => {
        run(options, audit)
      })
      audit.write("finished", {
        "exit_code": code,
        "reason": if options.dry_run {
          "preview"
        } else {
          "completed"
        },
      })
      code
    } catch {
      err => {
        let code = match err {
          @async.TimeoutError => 124
          @scanner.InputError(_) => 2
          _ => 1
        }
        audit.write("finished", {
          "exit_code": code,
          "reason": match err {
            @async.TimeoutError => "deadline"
            @scanner.InputError(_) => "rejected"
            _ => "error"
          },
          "error": err.to_string(),
        })
        @stdio.stderr.text.write(
          "mscan: " +
          (match err {
            @async.TimeoutError =>
              "global deadline exceeded; partial results retained"
            @scanner.InputError(message) => message
            _ => err.to_string()
          }) +
          "\n",
        )
        code
      }
    }
  })
  match outcome {
    Some(code) => code
    None => {
      @async.protect_from_cancel(() => {
        @async.with_timeout(1000, () => {
          audit.write("finished", { "exit_code": 130, "reason": "cancelled" })
        })
      })
      130
    }
  }
}
