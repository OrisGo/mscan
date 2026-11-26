///|
test "HTTP parser bounds evidence and handles Unicode title offsets" {
  let data = @utf8.encode(
    "HTTP/1.1 302 Found\r\nLoCaTiOn: http://example.invalid\r\n\r\nİ<TITLE>中文</TITLE>",
  )
  let info = http_info(data, false, true)
  assert_eq(info.http_status, Some(302))
  assert_eq(info.title, Some("中文"))
  assert_eq(info.location, Some("http://example.invalid"))
  assert_true(info.truncated)
  assert_eq(parse_banner(b"something", false).protocol, "unknown")
  assert_eq(terminal_text("title\u001b[31m\n"), "title [31m ")
}
