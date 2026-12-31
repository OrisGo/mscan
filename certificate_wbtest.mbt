///|
test "PEM encoding wraps base64 at 64 columns" {
  assert_eq(
    encode_pem(b"hello"),
    "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n",
  )
  let der = Bytes::make(48, 0)
  let pem = encode_pem(der)
  let lines = pem.split("\n").collect()
  assert_eq(lines[0], "-----BEGIN CERTIFICATE-----")
  assert_eq(lines[1].length(), 64)
  assert_eq(lines[2], "-----END CERTIFICATE-----")
  assert_eq(lines[3], "")
}
