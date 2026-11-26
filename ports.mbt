///|
fn decimal(text : StringView, maximum : Int32) -> Int32 raise InputError {
  guard !text.is_empty() else { raise InputError("expected a decimal number") }
  let mut value = 0
  for c in text {
    guard c is ('0'..<='9') else {
      raise InputError("invalid decimal: \{text}")
    }
    let digit = c.to_int() - 48
    guard value <= (maximum - digit) / 10 && digit <= maximum else {
      raise InputError("number out of range: \{text}")
    }
    value = value * 10 + digit
  }
  value
}

///|
/// Parse comma-separated ports and inclusive ranges. Results are sorted and unique.
///
/// ```mbt check
/// test {
///   assert_eq(@mscan.parse_ports("443,80,80-81"), [80, 81, 443])
/// }
/// ```
pub fn parse_ports(text : String) -> Array[Int32] raise InputError {
  let seen = FixedArray::make(65536, false)
  for token in text.split(",") {
    let parts = token.trim().split("-").collect()
    guard parts.length() == 1 || parts.length() == 2 else {
      raise InputError("invalid port range: \{token}")
    }
    let first = decimal(parts[0].trim(), 65535)
    let last = if parts.length() == 2 {
      decimal(parts[1].trim(), 65535)
    } else {
      first
    }
    guard first > 0 && first <= last else {
      raise InputError(
        "ports must be in 1..65535 with ascending ranges: \{token}",
      )
    }
    for port in first..<=last {
      seen[port] = true
    }
  }
  let result = []
  for port in 1..<=65535 {
    if seen[port] {
      result.push(port)
    }
  }
  result
}
