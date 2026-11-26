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
pub fn ScanResult::to_text(self : ScanResult) -> String {
  let suffix = match self.service {
    None => ""
    Some(info) =>
      " service=\{info.protocol}" +
      (match info.http_status {
        Some(code) => " status=\{code}"
        None => ""
      }) +
      (match info.title {
        Some(title) => " title=\{terminal_text(title)}"
        None => ""
      })
  }
  let detections = match self.detection {
    Some(report) if !report.findings.is_empty() =>
      " findings=" + report.findings.map(f => terminal_text(f.id)).join(",")
    _ => ""
  }
  let errors = (match self.error {
      Some(message) => " error=" + terminal_text(message)
      None => ""
    }) +
    (match self.probe_error {
      Some(message) => " probe_error=" + terminal_text(message)
      None => ""
    }) +
    (match self.detection {
      Some(report) if !report.errors.is_empty() =>
        " detector_errors=\{report.errors.length()}"
      _ => ""
    })
  "\{self.address}:\{self.port} \{self.state.to_string()} target=\{self.target} elapsed_ms=\{self.elapsed_ms}\{suffix}\{detections}\{errors}"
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
