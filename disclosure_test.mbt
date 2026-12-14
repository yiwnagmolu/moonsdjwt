///|
test "RFC 9901 Section 4.2.1 source-string hardening across whitespace & Unicode escapes" {
  // All three encodings represent ["_26bc4LT-ac6q2KI6cBW5es", "family_name", "Möbius"]
  // Each preserves its exact raw source string and produces its own exact digest.
  let v1 = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0"
  let v2 = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNXHUwMGY2Yml1cyJd"
  let v3 = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsImZhbWlseV9uYW1lIiwiTcO2Yml1cyJd"
  let d1 = @moonsdjwt.Disclosure::parse(v1[:])
  let d2 = @moonsdjwt.Disclosure::parse(v2[:])
  let d3 = @moonsdjwt.Disclosure::parse(v3[:])
  assert_eq(d1.salt, "_26bc4LT-ac6q2KI6cBW5es")
  assert_eq(d1.claim_name, Some("family_name"))
  assert_eq(d1.claim_value, Json::string("Möbius"))
  assert_eq(d2.claim_value, Json::string("Möbius"))
  assert_eq(d3.claim_value, Json::string("Möbius"))
  assert_eq(
    d1.digest(@moonsdjwt.Sha256),
    "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0",
  )
  assert_not_eq(d1.digest(@moonsdjwt.Sha256), d3.digest(@moonsdjwt.Sha256))

  // RFC 9901 Section 4.2.2 array element disclosure
  let arr_disc = @moonsdjwt.Disclosure::parse(
    "WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIkZSIl0"[:],
  )
  assert_eq(arr_disc.claim_name, None)
  assert_eq(arr_disc.claim_value, Json::string("FR"))
}

///|
test "Disclosure validation rejects reserved names and malformed shapes" {
  // Reserved claim name "_sd"
  let bad_sd = @moonsdjwt.Disclosure::new_element(
    salt="abc",
    value=Json::string("x"),
  )
  assert_eq(bad_sd.claim_name, None)

  let mut rejected_sd = false
  try {
    let _ = @moonsdjwt.Disclosure::new_property(
      salt="abc",
      name="_sd",
      value=Json::null(),
    )
  } catch {
    @moonsdjwt.ReservedClaimName("_sd") => rejected_sd = true
    _ => ()
  }
  assert_true(rejected_sd)

  let mut rejected_dots = false
  try {
    let _ = @moonsdjwt.Disclosure::new_property(
      salt="abc",
      name="...",
      value=Json::null(),
    )
  } catch {
    @moonsdjwt.ReservedClaimName("...") => rejected_dots = true
    _ => ()
  }
  assert_true(rejected_dots)
}

///|
test "Compact serialization parsing, formatting, and error cases" {
  let jwt = "eyJhbGciOiJFZERTQSJ9.eyJfc2QiOltdfQ.AA"
  let d = @moonsdjwt.Disclosure::new_property(
    salt="s1",
    name="given_name",
    value=Json::string("Alice"),
  )
  let bare = @moonsdjwt.parse_compact_presentation(
    (jwt + "~" + d.encoded + "~")[:],
  )
  assert_eq(bare.kb_jwt, None)
  assert_eq(bare.disclosures.length(), 1)
  assert_eq(bare.to_compact(), jwt + "~" + d.encoded + "~")

  // Missing trailing '~' with a disclosure (not a 3-part kb+jwt) must fail
  let mut failed_missing_tilde = false
  try {
    let _ = @moonsdjwt.parse_compact_presentation((jwt + "~" + d.encoded)[:])
  } catch {
    @moonsdjwt.MalformedCompact(_) => failed_missing_tilde = true
    _ => ()
  }
  assert_true(failed_missing_tilde)

  // Empty middle disclosure segment must fail
  let mut failed_empty_mid = false
  try {
    let _ = @moonsdjwt.parse_compact_presentation(
      (jwt + "~~" + d.encoded + "~")[:],
    )
  } catch {
    @moonsdjwt.MalformedCompact(_) => failed_empty_mid = true
    _ => ()
  }
  assert_true(failed_empty_mid)
}

///|
test "RFC 9901 Section 8.2/8.3 Flattened & General JWS JSON Serialization" {
  let d1 = "WyIyR0xDNDJzS1F2ZUNmR2ZyeU5STjl3IiwgInN1YiIsICJqb2huX2RvZV80MiJd"
  let flattened = "{\"header\":{\"disclosures\":[\"" +
    d1 +
    "\"]},\"payload\":\"eyJfc2QiOltdfQ\",\"protected\":\"eyJhbGciOiJFUzI1NiJ9\",\"signature\":\"AA\"}"
  let parsed = @moonsdjwt.parse_jws_json_serialization(flattened[:])
  assert_eq(parsed.disclosures.length(), 1)
  assert_eq(parsed.kb_jwt, None)
  let pres = parsed.to_presentation()
  assert_eq(pres.issuer_jwt, "eyJhbGciOiJFUzI1NiJ9.eyJfc2QiOltdfQ.AA")

  // General JSON with disclosures on second signature MUST be rejected (RFC 9901 §8.3)
  let bad_general = "{\"payload\":\"eyJfc2QiOltdfQ\",\"signatures\":[{\"protected\":\"eyJhbGciOiJFUzI1NiJ9\",\"signature\":\"AA\"},{\"header\":{\"disclosures\":[\"" +
    d1 +
    "\"]},\"protected\":\"eyJhbGciOiJFUzI1NiJ9\",\"signature\":\"BB\"}]}"
  let mut rejected_second = false
  try {
    let _ = @moonsdjwt.parse_jws_json_serialization(bad_general[:])
  } catch {
    @moonsdjwt.InvalidJwsJsonSerialization(_) => rejected_second = true
    _ => ()
  }
  assert_true(rejected_second)
}
