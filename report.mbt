///|
pub fn PortState::to_string(self : PortState) -> String {
  match self {
    Open => "open"
    Closed => "closed"
    TimedOut => "timed_out"
    Failed => "failed"
  }
}

///|
/// Stable JSONL record schema, with explicit state and optional error detail.
pub fn ScanResult::to_json(self : ScanResult) -> Json {
  {
    "target": self.target,
    "address": self.address,
    "port": self.port,
    "state": self.state.to_string(),
    "elapsed_ms": Json::number(self.elapsed_ms.to_double()),
    "error": match self.error {
      Some(message) => Json::string(message)
      None => Json::null()
    },
    "service": match self.service {
      Some(value) => value.to_json()
      None => Json::null()
    },
    "probe_error": json_string(self.probe_error),
    "attempts": self.attempts,
    "detection": match self.detection {
      Some(report) => @json.to_json(report)
      None => Json::null()
    },
  }
}

///|
pub let csv_header : String = "target,address,port,state,elapsed_ms,attempts,error,service,probe_error,detection"

///|
fn csv_field(text : String) -> String {
  "\"" + text.split("\"").collect().join("\"\"") + "\""
}

///|
pub fn ScanResult::to_csv(self : ScanResult) -> String {
  [
    csv_field(self.target),
    csv_field(self.address),
    self.port.to_string(),
    self.state.to_string(),
    self.elapsed_ms.to_string(),
    self.attempts.to_string(),
    csv_field(self.error.unwrap_or("")),
    csv_field(
      match self.service {
        Some(info) => info.to_json().stringify()
        None => ""
      },
    ),
    csv_field(self.probe_error.unwrap_or("")),
    csv_field(
      match self.detection {
        Some(report) => @json.to_json(report).stringify()
        None => ""
      },
    ),
  ].join(",")
}

///|
/// Quote a free-form value when it could blur the field boundary, and escape
/// quotes and backslashes so the one-line record stays unambiguous.
fn text_quoted(value : String) -> String {
  let text = terminal_text(value)
  let output = StringBuilder()
  let mut quote = text.is_empty()
  for c in text {
    if c == '"' || c == '\\' {
      quote = true
      output.write_char('\\')
      output.write_char(c)
    } else if c == ' ' || c == '=' {
      quote = true
      output.write_char(c)
    } else {
      output.write_char(c)
    }
  }
  if quote {
    "\"" + output.to_string() + "\""
  } else {
    output.to_string()
  }
}

///|
fn text_field(key : String, value : String) -> String {
  " " + key + "=" + text_quoted(value)
}

///|
/// Human-readable single-line record. Service evidence and certificate
/// summaries are included, free-form values are quoted, `target` is only shown
/// when it differs from the address, and elapsed time is placed last.
pub fn ScanResult::to_text(self : ScanResult) -> String {
  let output = StringBuilder()
  output.write_string("\{self.address}:\{self.port} \{self.state.to_string()}")
  match self.service {
    None => ()
    Some(info) => {
      output.write_string(text_field("service", info.protocol))
      if info.http_status is Some(code) {
        output.write_string(" status=\{code}")
      }
      if info.title is Some(title) {
        output.write_string(text_field("title", title))
      }
      if info.server is Some(server) {
        output.write_string(text_field("server", server))
      }
      if info.location is Some(location) {
        output.write_string(text_field("location", location))
      }
      if info.banner is Some(banner) {
        output.write_string(text_field("banner", banner))
      }
      if info.certificate is Some(cert) {
        output.write_string(text_field("cert_subject", cert.subject))
        output.write_string(text_field("cert_sha256", cert.sha256_fingerprint))
        output.write_string(text_field("cert_verify", cert.verification.status))
      }
      if info.certificate_error is Some(message) {
        output.write_string(text_field("cert_error", message))
      }
      if info.truncated {
        output.write_string(" truncated=true")
      }
      ()
    }
  }
  match self.detection {
    Some(report) if !report.findings.is_empty() => {
      output.write_string(" findings=")
      output.write_string(report.findings.map(f => text_quoted(f.id)).join(","))
    }
    _ => ()
  }
  if self.error is Some(message) {
    output.write_string(text_field("error", message))
  }
  if self.probe_error is Some(message) {
    output.write_string(text_field("probe_error", message))
  }
  match self.detection {
    Some(report) if !report.errors.is_empty() =>
      output.write_string(" detector_errors=\{report.errors.length()}")
    _ => ()
  }
  if self.target != self.address {
    output.write_string(text_field("target", self.target))
  }
  output.write_string(" elapsed_ms=\{self.elapsed_ms}")
  output.to_string()
}

///|
fn json_string(value : String?) -> Json {
  match value {
    Some(text) => Json::string(text)
    None => Json::null()
  }
}

///|
fn terminal_text(value : String) -> String {
  let output = StringBuilder()
  for c in value {
    output.write_char(
      if c.to_int() < 32 || c.to_int() == 127 {
        ' '
      } else {
        c
      },
    )
  }
  output.to_string()
}

///|
pub fn ServiceInfo::to_json(self : ServiceInfo) -> Json {
  {
    "protocol": self.protocol,
    "banner": json_string(self.banner),
    "http_status": match self.http_status {
      Some(code) => Json::number(code.to_double())
      None => Json::null()
    },
    "title": json_string(self.title),
    "server": json_string(self.server),
    "location": json_string(self.location),
    "certificate_der_base64": json_string(self.certificate_der_base64),
    "certificate": match self.certificate {
      Some(info) => @json.to_json(info)
      None => Json::null()
    },
    "certificate_error": json_string(self.certificate_error),
    "tls_verified": false,
    "truncated": self.truncated,
  }
}
