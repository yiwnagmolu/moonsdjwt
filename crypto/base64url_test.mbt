///|
test "RFC 4648 test vectors without padding" {
  assert_eq(@crypto.base64url_encode(b""[:]), "")
  assert_eq(@crypto.base64url_encode(b"f"[:]), "Zg")
  assert_eq(@crypto.base64url_encode(b"fo"[:]), "Zm8")
  assert_eq(@crypto.base64url_encode(b"foo"[:]), "Zm9v")
  assert_eq(@crypto.base64url_encode(b"foob"[:]), "Zm9vYg")
  assert_eq(@crypto.base64url_encode(b"fooba"[:]), "Zm9vYmE")
  assert_eq(@crypto.base64url_encode(b"foobar"[:]), "Zm9vYmFy")
  // URL-safe alphabet check (- and _ instead of + and /)
  let special = b"\xfb\xff\xbf"
  assert_eq(@crypto.base64url_encode(special[:]), "-_-_")
  assert_eq(@crypto.base64url_decode("-_-_"[:]), special)
  assert_eq(@crypto.base64url_decode("Zm9vYmE"[:]), b"fooba")
  assert_eq(@crypto.base64url_decode("Zm8"[:]), b"fo")
  assert_eq(@crypto.base64url_decode("Zg"[:]), b"f")
  assert_eq(@crypto.base64url_decode(""[:]), b"")
}

///|
test "UTF-8 roundtrip and RFC 9901 disclosure string" {
  let encoded = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0"
  let raw = @crypto.base64url_decode(encoded[:])
  let text = @utf8.decode(raw[:])
  assert_eq(text, "[\"_26bc4LT-ac6q2KI6cBW5es\", \"family_name\", \"Möbius\"]")
  assert_eq(@crypto.base64url_encode(raw[:]), encoded)
}

///|
test "reject padding, standard base64 chars, whitespace, bad length, and non-zero pad bits" {
  let rejects = [
    "Zg==", "Zm8=", "+/_-", "Zm 9v", "Zm9v\n", "A", "Zm9vA",
    // "Zg" has v1 = 'g' (32 = 0b100000); changing bit 0 -> 'h' (33 = 0b100001) has non-zero low 4 bits
     "Zh",
    // "Zm8" has v2 = '8' (60 = 0b111100); changing bit 0 -> '9' (61 = 0b111101) has non-zero low 2 bits
     "Zm9",
  ]
  for bad in rejects {
    let mut failed = false
    try {
      let _ = @crypto.base64url_decode(bad[:])
    } catch {
      _ => failed = true
    }
    assert_true(failed)
  }
}

///|
test "constant-time equality" {
  assert_true(@crypto.ct_eq(b"hello"[:], b"hello"[:]))
  assert_false(@crypto.ct_eq(b"hello"[:], b"hellO"[:]))
  assert_false(@crypto.ct_eq(b"hello"[:], b"hell"[:]))
  assert_true(@crypto.ct_eq(b""[:], b""[:]))
}
