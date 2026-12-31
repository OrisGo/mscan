///|
test "HTTP framing rejects ambiguous lengths and malformed chunks" {
  for
    data in [
      b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx", b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\nx",
      b"HTTP/1.1 200 OK\r\n folded: header\r\n\r\n",
    ] {
    try http_head(data) catch {
      InputError(_) => ()
    } noraise {
      _ => fail("expected invalid framing")
    }
  }
  try http_chunks(b"1\r\nx!!", 100) catch {
    InputError(_) => ()
  } noraise {
    _ => fail("expected invalid chunk delimiter")
  }
  assert_false(http_chunks(b"10\r\nabc", 100).complete)
  assert_false(http_chunks(b"0\r\n\r", 100).complete)
  assert_true(http_chunks(b"0\r\n\r\n", 100).complete)
}

///|
test "chunk extensions trailers and informational responses are supported" {
  let data = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n0\r\nX-Trailer: yes\r\n\r\n"
  let head = http_head(data).unwrap()
  assert_eq(head.code, 200)
  let body = http_body(data, head, false, 100)
  assert_eq(body.data, b"abc")
  assert_true(body.complete)
}

///|
test "gzip and deflate decode under an independent output cap" {
  let payload = b"<title>Hello &amp; &#x4e2d;&#25991;</title>"
  for
    (encoding, compressed) in [
      ("gzip", @gzip.compress(payload)),
      ("deflate", @zlib.compress(payload)),
    ] {
    let header = @utf8.encode(
      "HTTP/1.1 200 OK\r\nContent-Encoding: \{encoding}\r\nContent-Length: \{compressed.length()}\r\n\r\n",
    )
    let data = header + compressed
    assert_eq(http_info(data, false, false).title, Some("Hello & 中文"))
    try http_info(data, false, false, max_decoded_bytes=8) catch {
      _ => ()
    } noraise {
      _ => fail("decompression output cap must be enforced")
    }
  }
  assert_eq(
    html_title(
      "<TITLE class='x'>&quot;A&quot;&nbsp;&#128640; &unknown;</TITLE>",
    ),
    Some("\"A\" 🚀 &unknown;"),
  )
}

///|
async test "Content-Length finishes without waiting for keep-alive close" {
  let (reader, writer) = @io.memory_pipe()
  defer reader.close()
  defer writer.close()
  @async.with_task_group(group => {
    group.spawn_bg(() => {
      writer.write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n<title>x</title>!",
      )
    })
    let bytes = @async.with_timeout(100, () => {
      read_http(reader, 4096, on_data=_ => ())
    })
    assert_eq(http_info(bytes, false, false).title, Some("x"))
  })
}

///|
test "incremental chunk parser handles one-byte growth" {
  let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n0\r\nX-Trailer: yes\r\n\r\n"
  let head = http_head(wire).unwrap()
  let buffer = wire.to_fixedarray()
  let progress : ChunkProgress = {
    offset: head.body_offset,
    remaining: 0,
    state: SizeLine,
  }
  let mut completed_at = -1
  for used in head.body_offset..<=wire.length() {
    if chunk_progress(progress, buffer, used) {
      completed_at = used
      break
    }
  }
  assert_eq(completed_at, wire.length())
}

///|
async test "incremental reader skips streamed informational responses" {
  let (reader, writer) = @io.memory_pipe()
  defer reader.close()
  defer writer.close()
  @async.with_task_group(group => {
    group.spawn_bg(() => {
      writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
      @async.sleep(2)
      writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
    })
    let bytes = @async.with_timeout(100, () => {
      read_http(reader, 4096, on_data=_ => ())
    })
    let info = http_info(bytes, false, false)
    assert_eq(info.http_status, Some(200))
    assert_eq(info.title, None)
  })
}

///|
async test "split chunked framing is reconstructed before title parsing" {
  let (reader, writer) = @io.memory_pipe()
  defer reader.close()
  defer writer.close()
  @async.with_task_group(group => {
    group.spawn_bg(() => {
      writer.write(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n<title>x\r\n",
      )
      @async.sleep(2)
      writer.write(b"8\r\n</title>\r\n0\r\n\r\n")
    })
    let bytes = read_http(reader, 4096, on_data=_ => ())
    assert_eq(http_info(bytes, false, false).title, Some("x"))
  })
}
