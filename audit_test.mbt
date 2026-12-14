///|
test "Security auditor flags low salt entropy, concealed validity claims, missing typ, and broken sd_hash" {
  let priv_jwk = @jws.PrivateJwk::parse(
    "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"}"[:],
  )
  let signer = @jws.JwkSigner::new(priv_jwk)
  let issued = @moonsdjwt.issue_sd_jwt(
    {
      "iss": Json::string("https://issuer.example"),
      "exp": Json::number(1800000000.0),
      "given_name": Json::string("Bob"),
    },
    @moonsdjwt.ClaimFrame::from_paths(["exp", "given_name"]),
    signer,
    salt_source=@moonsdjwt.Deterministic(["short", "valid-16byte-salt-1234"]),
  )
  let report = @moonsdjwt.audit_token(issued.compact[:])
  assert_false(report.has_errors())
  assert_true(report.has_warnings())
  let codes = report.findings.map(fn(f) { f.code })
  assert_true(codes.contains("RFC9901-S9.11-MISSING-EXPLICIT-TYP"))
  assert_true(codes.contains("RFC9901-S9.3-LOW-SALT-ENTROPY"))
  assert_true(codes.contains("RFC9901-S9.7-CONCEALED-VALIDITY-CLAIM"))

  // Healthy SD-JWT with explicit typ, random 128-bit salts, and decoys produces 0 warnings
  let clean = @moonsdjwt.issue_sd_jwt(
    {
      "iss": Json::string("https://issuer.example"),
      "sub": Json::string("u1"),
      "email": Json::string("u1@example.com"),
    },
    @moonsdjwt.ClaimFrame::from_paths(["email"], decoys=2),
    signer,
    holder_jwk=priv_jwk.to_public(),
    typ="example+sd-jwt",
    salt_source=@moonsdjwt.Seeded("clean-audit"),
  )
  let clean_report = @moonsdjwt.audit_token(clean.compact[:])
  assert_false(clean_report.has_errors())
  assert_false(clean_report.has_warnings())
  assert_eq(clean_report.undisclosed_or_decoy_count, 2)

  // Tampered KB-JWT sd_hash produces Error finding
  let fake_kb = @jws.sign_compact_jws(
    {
      "iat": Json::number(1700000000.0),
      "aud": Json::string("https://v.example"),
      "nonce": Json::string("n1"),
      "sd_hash": Json::string("wrong-hash"),
    },
    signer,
    typ="kb+jwt",
  )
  let broken_report = @moonsdjwt.audit_token((clean.compact + fake_kb)[:])
  assert_true(broken_report.has_errors())
  assert_eq(broken_report.kb_sd_hash_valid, Some(false))
}
