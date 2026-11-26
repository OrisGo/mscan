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
  }
}

///|
pub let csv_header : String = "target,address,port,state,elapsed_ms,attempts,error,service,probe_error"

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
  "\{self.address}:\{self.port} \{self.state.to_string()} target=\{self.target} elapsed_ms=\{self.elapsed_ms}\{suffix}"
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
    "tls_verified": false,
    "truncated": self.truncated,
  }
}
