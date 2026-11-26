///|
#derive(Debug, Eq)
pub(all) enum ProbeMode {
  Disabled
  Auto
  Banner
  Http
  Https
}

///|
#derive(Debug)
pub struct ServiceInfo {
  protocol : String
  banner : String?
  http_status : Int32?
  title : String?
  server : String?
  location : String?
  certificate_der_base64 : String?
  truncated : Bool
}

///|
fn service(protocol : String) -> ServiceInfo {
  {
    protocol,
    banner: None,
    http_status: None,
    title: None,
    server: None,
    location: None,
    certificate_der_base64: None,
    truncated: false,
  }
}

///|
fn parse_banner(bytes : BytesView, truncated : Bool) -> ServiceInfo {
  let text = @utf8.decode_lossy(bytes)
  let first = text.split("\n").next().unwrap_or("").trim().to_owned()
  let protocol = if first.has_prefix("SSH-2.0-") ||
    first.has_prefix("SSH-1.99-") {
    "ssh"
  } else if first.has_prefix("HTTP/1.") {
    "http"
  } else {
    "unknown"
  }
  { ..service(protocol), banner: Some(first), truncated, }
}

///|
fn http_info(
  bytes : BytesView,
  secure : Bool,
  truncated : Bool,
) -> ServiceInfo raise InputError {
  let text = @utf8.decode_lossy(bytes)
  let lines = text.split("\r\n").collect()
  let first = lines[0].split(" ").collect()
  guard first.length() >= 2 &&
    (first[0] == "HTTP/1.0" || first[0] == "HTTP/1.1") else {
    raise InputError("response is not HTTP/1.x")
  }
  let status = decimal(first[1], 599)
  guard status >= 100 else { raise InputError("invalid HTTP status") }
  let mut server = None
  let mut location = None
  for line in lines[1:] {
    if line.is_empty() {
      break
    }
    if line.split_once(":") is Some((name, value)) {
      match name.to_owned().to_lower() {
        "server" => server = Some(value.trim().to_owned())
        "location" => location = Some(value.trim().to_owned())
        _ => ()
      }
    }
  }
  let mut title = None
  if text.split_once("\r\n\r\n") is Some((_, body)) {
    let lower = ascii_lower(body)
    if lower.find("<title>") is Some(start) &&
      lower.find("</title>") is Some(end) &&
      end >= start + 7 {
      let original = body.to_owned()
      if original[start:start + 7].to_owned().to_lower() == "<title>" {
        title = Some(original[start + 7:end].trim().to_owned())
      }
    }
  }
  {
    ..service(if secure { "https" } else { "http" }),
    http_status: Some(status),
    title,
    server,
    location,
    truncated,
  }
}

///|
async fn[R : @io.BinaryReader] read_http(
  reader : R,
  max_bytes : Int32,
  on_data~ : (Bytes) -> Unit,
) -> Bytes {
  let buffer = FixedArray::make(max_bytes, b'\x00')
  let mut used = 0
  while used < max_bytes {
    let count = reader.read_into(buffer.mut_view(start=used))
    if count == 0 {
      break
    }
    used += count
    on_data(Bytes::from_array(buffer[:used].to_owned()))
    // Stop after title or a bodyless redirect. Never follow Location automatically.
    let text = @utf8.decode_lossy(Bytes::from_array(buffer[:used].to_owned()))
    if text.to_lower().contains("</title>") {
      break
    }
    if text.split_once("\r\n\r\n") is Some((headers, _)) &&
      headers.to_owned().to_lower().contains("\r\nlocation:") {
      break
    }
  }
  Bytes::from_array(buffer[:used].to_owned())
}

///|
async fn probe_connection(
  socket : @socket.Tcp,
  target : String,
  address : @socket.Addr,
  mode : ProbeMode,
  timeout_ms : Int32,
  max_bytes : Int32,
) -> (ServiceInfo?, String?) {
  let mut found : ServiceInfo? = None
  let failure = try {
    @async.with_timeout(timeout_ms, () => {
      let secure = mode == Https ||
        (mode == Auto && address.port.to_int() is (443 | 8443 | 9443))
      let send_http = mode == Http ||
        secure ||
        (
          mode == Auto &&
          address.port.to_int() is (80 | 8000 | 8008 | 8080 | 8081 | 8888)
        )
      if send_http {
        let request = @utf8.encode(
          "GET / HTTP/1.0\r\nHost: \{target}:\{address.port}\r\nUser-Agent: mscan/0.1\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
        )
        if secure {
          let tls = @tls.Tls::client(
            socket,
            host=target,
            trust=NoVerification,
            require_shutdown=false,
          )
          defer tls.close()
          let cert = tls.get_peer_certificate()
          let certificate = match cert {
            Some(cert) => {
              guard cert.length() <= 65536 else {
                raise InputError("certificate exceeds 64 KiB")
              }
              Some(@base64.encode(cert))
            }
            None => None
          }
          found = Some({
            ..service("tls"),
            certificate_der_base64: certificate,
          })
          tls.write(request)
          let response = read_http(tls, max_bytes, on_data=bytes => {
            try http_info(bytes, true, bytes.length() == max_bytes) catch {
              _ => ()
            } noraise {
              info =>
                found = Some({ ..info, certificate_der_base64: certificate, })
            }
          })
          found = Some({
            ..http_info(response, true, response.length() == max_bytes),
            certificate_der_base64: certificate,
          })
        } else {
          socket.write(request)
          let response = read_http(socket, max_bytes, on_data=bytes => {
            try http_info(bytes, false, bytes.length() == max_bytes) catch {
              _ => ()
            } noraise {
              info => found = Some(info)
            }
          })
          found = Some(
            http_info(response, false, response.length() == max_bytes),
          )
        }
      } else {
        let buffer = FixedArray::make(max_bytes, b'\x00')
        let mut used = 0
        while used < max_bytes {
          let count = socket.read_into(buffer.mut_view(start=used))
          if count == 0 {
            break
          }
          used += count
          let bytes = Bytes::from_array(buffer[:used].to_owned())
          found = Some(parse_banner(bytes, used == max_bytes))
          if bytes.iter().any(b => b == b'\n') {
            break
          }
        }
      }
    })
    None
  } catch {
    err => Some(err.to_string())
  }
  (found, failure)
}

///|
fn ascii_lower(text : StringView) -> String {
  let output = StringBuilder()
  for c in text {
    output.write_char(
      if c is ('A'..<='Z') {
        (c.to_int() + 32).unsafe_to_char()
      } else {
        c
      },
    )
  }
  output.to_string()
}
