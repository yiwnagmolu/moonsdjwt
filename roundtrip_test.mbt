///|
test "Issuer -> Holder -> Verifier end-to-end roundtrip: recursive, structured, array elements, decoys, SHA-384/512" {
  let issuer_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\",\"kid\":\"issuer-ed\"}"[:],
  )
  let holder_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"yfqp2EW6dRZrXCFXZrHWk05Qw9s26JsSe4piKxIPZyE\"}"[:],
  )
  let iss_signer = @jws.JwkSigner::new(issuer_priv)
  let iss_verifier = @jws.JwkVerifier::new(issuer_priv.to_public())
  let hold_signer = @jws.JwkSigner::new(holder_priv)

  let claims : Map[String, Json] = {
    "iss": Json::string("https://pid.example.org"),
    "sub": Json::string("user-99"),
    "iat": Json::number(1700000000.0),
    "exp": Json::number(1900000000.0),
    "given_name": Json::string("Lin"),
    "family_name": Json::string("Wei"),
    "address": Json::object({
      "street_address": Json::string("100 Science Ave"),
      "locality": Json::string("Shenzhen"),
      "country": Json::string("CN"),
    }),
    "nationalities": Json::array([Json::string("CN"), Json::string("SG")]),
  }

  // Recursive: "address" itself AND "address.street_address" + "address.locality",
  // plus array element 1 ("SG"), plus 3 decoy digests, using sha-384!
  let frame = @moonsdjwt.ClaimFrame::from_paths(
    [
      "given_name", "family_name", "address", "address.street_address", "address.locality",
      "nationalities[1]",
    ],
    decoys=3,
  )
  let issued = @moonsdjwt.issue_sd_jwt(
    claims,
    frame,
    iss_signer,
    hash_alg=@moonsdjwt.Sha384,
    holder_jwk=holder_priv.to_public(),
    typ="dc+sd-jwt",
    salt_source=@moonsdjwt.Seeded("test-seed-1"),
  )
  assert_eq(issued.disclosures.length(), 6)

  // Holder receives and validates the issued SD-JWT
  let cred = @moonsdjwt.HolderCredential::receive(
    issued.compact[:],
    iss_verifier,
  )
  let paths = cred.disclosed_paths()
  assert_true(paths.contains("address"))
  assert_true(paths.contains("address.locality"))
  assert_true(paths.contains("nationalities[1]"))

  // Holder selectively discloses ONLY "address.locality" and "nationalities[1]".
  // HolderCredential::present MUST automatically include ancestor "address"!
  let kb_pres = cred.present(["address.locality", "nationalities[1]"], key_binding={
    signer: hold_signer,
    aud: "https://rp.example.com",
    nonce: "nonce-xyz",
    iat: 1700000050L,
  })

  // Holder MUST reject receiving an SD-JWT+KB (RFC 9901 §7.2)
  let mut holder_rejected_kb = false
  try {
    let _ = @moonsdjwt.HolderCredential::receive(kb_pres[:], iss_verifier)
  } catch {
    @moonsdjwt.UnexpectedKeyBinding => holder_rejected_kb = true
    _ => ()
  }
  assert_true(holder_rejected_kb)

  // Verifier checks the SD-JWT+KB
  let policy : @moonsdjwt.VerificationPolicy = {
    ..@moonsdjwt.VerificationPolicy::default(),
    require_key_binding: true,
    expected_aud: Some("https://rp.example.com"),
    expected_nonce: Some("nonce-xyz"),
    expected_typ: Some("dc+sd-jwt"),
    now: Some(1700000060L),
    kb_max_age_seconds: Some(120L),
    required_claims: ["iss", "sub"],
  }
  let verified = @moonsdjwt.verify_presentation(
    kb_pres[:],
    iss_verifier,
    policy~,
  )
  assert_eq(verified.sd_alg, @moonsdjwt.Sha384)
  assert_true(verified.key_binding_verified)
  // 3 disclosures sent: address (ancestor) + address.locality + nationalities[1]
  assert_eq(verified.disclosed_count, 3)
  assert_false(verified.processed_payload.contains("given_name"))
  assert_false(verified.processed_payload.contains("family_name"))
  assert_eq(
    verified.processed_payload.get("nationalities"),
    Some(Json::array([Json::string("CN"), Json::string("SG")])),
  )
  match verified.processed_payload.get("address") {
    Some(Object(addr)) => {
      // "country" was plaintext inside "address", "locality" was disclosed,
      // "street_address" was concealed and NOT disclosed.
      assert_eq(addr.get("country"), Some(Json::string("CN")))
      assert_eq(addr.get("locality"), Some(Json::string("Shenzhen")))
      assert_false(addr.contains("street_address"))
    }
    _ => fail("expected reconstructed address object")
  }
}

///|
test "SHA-512 issuance + JWS Flattened JSON Serialization roundtrip" {
  let sym = @jws.PrivateJwk::parse(
    "{\"kty\":\"oct\",\"k\":\"c2VjcmV0LWtleS0zMi1ieXRlcy1sb25nLTAxMjM0NTY\"}"[:],
  )
  let signer = @jws.JwkSigner::new(sym, alg="HS512")
  let verifier = @jws.JwkVerifier::new(sym.to_public(), expected_alg="HS512")
  let issued = @moonsdjwt.issue_sd_jwt(
    { "sub": Json::string("u1"), "email": Json::string("u1@example.com") },
    @moonsdjwt.ClaimFrame::from_paths(["email"]),
    signer,
    hash_alg=@moonsdjwt.Sha512,
    salt_source=@moonsdjwt.Deterministic(["fixed-salt-0123456789"]),
  )
  let json_env = issued.to_presentation().to_flattened_jws_json()
  let verified = @moonsdjwt.verify_jws_json_presentation(
    json_env.stringify()[:],
    verifier,
  )
  assert_eq(verified.sd_alg, @moonsdjwt.Sha512)
  assert_eq(
    verified.processed_payload.get("email"),
    Some(Json::string("u1@example.com")),
  )
}
