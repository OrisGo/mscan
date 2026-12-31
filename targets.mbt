///|
priv struct IpRange {
  first : Int64
  last : Int64
}

///|
fn ranges_contain(ranges : Array[IpRange], value : Int64) -> Bool {
  let mut low = 0
  let mut high = ranges.length()
  while low < high {
    let middle = low + (high - low) / 2
    let range = ranges[middle]
    if value < range.first {
      high = middle
    } else if value > range.last {
      low = middle + 1
    } else {
      return true
    }
  }
  false
}

///|
/// A compact target plan. CIDRs are normalized, merged and excluded before iteration.
struct TargetPlan {
  ranges : Array[IpRange]
  hosts : Array[String]
  excluded_ranges : Array[IpRange]
  excluded_hosts : Set[String]
}

///|
fn ipv4(text : StringView) -> Int64 raise InputError {
  let parts = text.split(".").collect()
  guard parts.length() == 4 else { raise InputError("invalid IPv4: \{text}") }
  let mut value = 0L
  for part in parts {
    value = value * 256 + decimal(part, 255).to_int64()
  }
  value
}

///|
fn range_of(text : StringView) -> IpRange? raise InputError {
  if text.contains("/") {
    let parts = text.split("/").collect()
    guard parts.length() == 2 else {
      raise InputError("invalid IPv4 CIDR: \{text}")
    }
    guard !parts[0].contains(":") else {
      raise InputError(
        "IPv6 CIDR expansion is not implemented; list individual IPv6 addresses: \{text}",
      )
    }
    let ip = ipv4(parts[0])
    let prefix = decimal(parts[1], 32)
    let size = 1L << (32 - prefix)
    let first = ip / size * size
    Some({ first, last: first + size - 1, })
  } else {
    try ipv4(text) catch {
      _ => None
    } noraise {
      ip => Some({ first: ip, last: ip, })
    }
  }
}

///|
fn normalize(ranges : Array[IpRange]) -> Array[IpRange] {
  ranges.sort_by((a, b) => a.first.compare(b.first))
  let result : Array[IpRange] = []
  for item in ranges {
    if result.last() is Some(previous) && item.first <= previous.last + 1 {
      result[result.length() - 1] = {
        first: previous.first,
        last: Int64::max(previous.last, item.last),
      }
    } else {
      result.push(item)
    }
  }
  result
}

///|
fn subtract(
  ranges : Array[IpRange],
  excluded : Array[IpRange],
) -> Array[IpRange] {
  let result = []
  for item in ranges {
    let mut first = item.first
    for cut in excluded {
      if cut.last < first {
        continue
      }
      if cut.first > item.last {
        break
      }
      if cut.first > first {
        result.push({ first, last: cut.first - 1, })
      }
      first = Int64::max(first, cut.last + 1)
      if first > item.last {
        break
      }
    }
    if first <= item.last {
      result.push({ first, last: item.last, })
    }
  }
  result
}

///|
fn host_key(text : StringView) -> String raise InputError {
  if text.contains(":") || text.has_prefix("[") {
    let ip = @socket.IpAddr::parse(text) catch {
      _ => raise InputError("invalid IPv6 address: \{text}")
    }
    return ip.to_string()
  }
  guard text.length() <= 253 && !text.is_empty() else {
    raise InputError("invalid hostname: \{text}")
  }
  let name = text.to_owned().to_lower()
  let bare = name.trim_end(chars=".")
  for label in bare.split(".") {
    guard !label.is_empty() &&
      label.length() <= 63 &&
      !label.has_prefix("-") &&
      !label.has_suffix("-") else {
      raise InputError("invalid hostname: \{text}")
    }
    for c in label {
      guard c is ('a'..<='z' | '0'..<='9' | '-') else {
        raise InputError("invalid hostname: \{text}")
      }
    }
  }
  // A malformed numeric address must not silently become a DNS name.
  if bare.contains(".") && bare.iter().all(c => c is ('0'..<='9' | '.')) {
    raise InputError("invalid IPv4 address: \{text}")
  }
  bare.to_owned()
}

///|
/// Build a reusable plan without expanding CIDR hosts into memory.
/// IPv4 CIDRs include all addresses, including network and broadcast addresses.
pub fn TargetPlan::parse(
  targets : ArrayView[String],
  exclude~ : ArrayView[String] = [],
) -> TargetPlan raise InputError {
  let ranges = []
  let hosts : Set[String] = Set([])
  let excluded_ranges = []
  let excluded_hosts : Set[String] = Set([])
  for text in exclude {
    let value = text.trim()
    match range_of(value) {
      Some(range) => excluded_ranges.push(range)
      None => excluded_hosts.insert(host_key(value)) |> ignore
    }
  }
  for text in targets {
    let value = text.trim()
    match range_of(value) {
      Some(range) => ranges.push(range)
      None => hosts.insert(host_key(value)) |> ignore
    }
  }
  let excluded_ranges = normalize(excluded_ranges)
  let plan : TargetPlan = {
    ranges: subtract(normalize(ranges), excluded_ranges),
    hosts: [],
    excluded_ranges,
    excluded_hosts,
  }
  for host in hosts {
    if excluded_hosts.contains(host) {
      continue
    }
    // DNS names stay in the plan until their resolved IP can be checked.
    let excluded = try @socket.IpAddr::parse(host) catch {
      _ => false
    } noraise {
      ip => plan.excludes(ip)
    }
    if !excluded {
      plan.hosts.push(host)
    }
  }
  plan
}

///|
/// Iterate normalized targets in bounded memory. Numeric IPv4 targets come first.
pub fn TargetPlan::hosts(self : TargetPlan) -> Iter[String] {
  let mut range_index = 0
  let mut address = if self.ranges.is_empty() {
    0L
  } else {
    self.ranges[0].first
  }
  let mut host_index = 0
  Iter(() => {
    if range_index < self.ranges.length() {
      let result = @socket.IpAddr::v4(address.to_uint()).to_string()
      address += 1
      if address > self.ranges[range_index].last {
        range_index += 1
        if range_index < self.ranges.length() {
          address = self.ranges[range_index].first
        }
      }
      Some(result)
    } else if host_index < self.hosts.length() {
      let result = self.hosts[host_index]
      host_index += 1
      Some(result)
    } else {
      None
    }
  })
}

///|
fn TargetPlan::excludes(self : TargetPlan, ip : @socket.IpAddr) -> Bool {
  match canonical_ip(ip) {
    Ipv4(value) => {
      if ranges_contain(self.excluded_ranges, value.to_int64()) {
        return true
      }
      match ip {
        Ipv4(_) => false
        _ =>
          !self.excluded_hosts.is_empty() &&
          self.excluded_hosts.contains(ip.to_string())
      }
    }
    _ =>
      !self.excluded_hosts.is_empty() &&
      self.excluded_hosts.contains(ip.to_string())
  }
}
