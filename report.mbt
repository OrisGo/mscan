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
  }
}

///|
pub fn ScanResult::to_text(self : ScanResult) -> String {
  "\{self.address}:\{self.port} \{self.state.to_string()} target=\{self.target} elapsed_ms=\{self.elapsed_ms}"
}
