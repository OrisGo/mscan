///|
async test "certificate inspection rejects oversized or empty data before spawning" {
  for bytes in [b"", Bytes::make(65537, 0)] {
    try
      @mscan.inspect_certificate(
        bytes,
        "localhost",
        openssl="/nonexistent/openssl",
      )
    catch {
      @mscan.InputError(_) => ()
      err => raise err
    } noraise {
      _ => fail("expected certificate size rejection")
    }
  }
}
