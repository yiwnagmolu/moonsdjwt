///|
test "JWK parse/to_json roundtrip and cnf.jwk extraction" {
  let ec_pub_str = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ\",\"y\":\"Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8\",\"kid\":\"issuer-1\"}"
  let ec_pub = @jws.PublicJwk::parse(ec_pub_str[:])
  assert_eq(ec_pub.kid(), Some("issuer-1"))
  let reparsed = @jws.PublicJwk::from_json(ec_pub.to_json())
  assert_eq(reparsed, ec_pub)

  // cnf.jwk extraction
  let payload_json = @json.parse(
    "{\"sub\":\"u1\",\"cnf\":{\"jwk\":{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc\",\"y\":\"ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ\"}}}"[:],
  )
  match payload_json {
    Object(m) => {
      let cnf_key = @jws.extract_cnf_jwk(m)
      assert_true(cnf_key is Some(_))
    }
    _ => fail("expected object")
  }
}

///|
test "JWS sign and verify across ES256, EdDSA, HS256, and security rejections" {
  // ES256
  let ec_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"yfqp2EW6dRZrXCFXZrHWk05Qw9s26JsSe4piKxIPZyE\",\"kid\":\"k-ec\"}"[:],
  )
  let ec_signer = @jws.JwkSigner::new(ec_priv)
  let ec_verifier = @jws.JwkVerifier::new(ec_priv.to_public())
  let claims : Map[String, Json] = {
    "sub": Json::string("alice"),
    "ok": Json::boolean(true),
  }
  let jwt = @jws.sign_compact_jws(claims, ec_signer, typ="example+sd-jwt")
  let verified = @jws.verify_compact_jws(
    jwt[:],
    ec_verifier,
    expected_typ="example+sd-jwt",
  )
  assert_eq(verified.alg, "ES256")
  assert_eq(verified.kid, Some("k-ec"))

  // EdDSA
  let okp_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\",\"kid\":\"k-ed\"}"[:],
  )
  let ed_signer = @jws.JwkSigner::new(okp_priv)
  let ed_verifier = @jws.JwkVerifier::new(okp_priv.to_public())
  let ed_jwt = @jws.sign_compact_jws(claims, ed_signer, typ="kb+jwt")
  let ed_verified = @jws.verify_compact_jws(
    ed_jwt[:],
    ed_verifier,
    expected_typ="kb+jwt",
  )
  assert_eq(ed_verified.alg, "EdDSA")

  // Algorithm confusion attack: verifying HS256 token with EC public key must fail!
  let oct_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"oct\",\"k\":\"c2VjcmV0LWtleS0zMi1ieXRlcy1sb25nLTAxMjM0NTY\"}"[:],
  )
  let hs_signer = @jws.JwkSigner::new(oct_priv, alg="HS256")
  let hs_jwt = @jws.sign_compact_jws(claims, hs_signer)
  let mut confusion_rejected = false
  try {
    let _ = @jws.verify_compact_jws(hs_jwt[:], ec_verifier)
  } catch {
    @jws.SignatureInvalid(_) => confusion_rejected = true
    _ => ()
  }
  assert_true(confusion_rejected)

  // alg: "none" must be strictly rejected
  let none_hdr = @crypto.base64url_encode(b"{\"alg\":\"none\"}"[:])
  let none_pay = @crypto.base64url_encode(b"{\"sub\":\"attacker\"}"[:])
  let none_jwt = none_hdr + "." + none_pay + ".AA"
  let mut none_rejected = false
  try {
    let _ = @jws.parse_compact_jws(none_jwt[:])
  } catch {
    @jws.AlgorithmNoneForbidden => none_rejected = true
    _ => ()
  }
  assert_true(none_rejected)

  // JWKS kid routing
  let jwks = @jws.JwksVerifier::new([ec_priv.to_public(), okp_priv.to_public()])
  let routed = @jws.verify_compact_jws(ed_jwt[:], jwks)
  assert_eq(routed.alg, "EdDSA")
}
