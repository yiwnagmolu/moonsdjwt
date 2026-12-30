///|
test "audit reports reused salts across different disclosures without printing their values" {
  let (issuer, _, _, _) = make_test_keys()
  let claims : Map[String, Json] = {
    "name": Json::string("Alice"),
    "roles": Json::array([Json::string("member")]),
  }
  let salt = "MDEyMzQ1Njc4OWFiY2RlZg"
  let issued = @moonsdjwt.issue_sd_jwt(
    claims,
    @moonsdjwt.ClaimFrame::from_claims(claims, ["name", "roles[0]"]),
    @jws.JwkSigner::new(issuer),
    typ="example+sd-jwt",
    salt_source=@moonsdjwt.Deterministic([salt, salt]),
  )
  let report = @moonsdjwt.audit_token(issued.compact[:])
  assert_true(report.has_warnings())
  assert_false(report.has_errors())
  let codes = report.findings.map(fn(f) { f.code })
  assert_true(codes.contains("RFC9901-S9.3-REUSED-SALT"))
  assert_false(codes.contains("RFC9901-S9.3-LOW-SALT-ENTROPY"))
  for f in report.findings {
    assert_false(f.message.contains(salt))
  }
  let wallet = @moonsdjwt.HolderCredential::from_unverified(issued.compact[:])
  let partial = wallet.present(["name"])
  assert_false(@moonsdjwt.audit_token(partial[:]).has_warnings())
  let duplicate = partial + wallet.select_disclosures(["name"])[0].encoded + "~"
  let repeated = @moonsdjwt.audit_token(duplicate[:])
  assert_true(repeated.has_errors())
  assert_false(
    repeated.findings.map(fn(f) { f.code }).contains("RFC9901-S9.3-REUSED-SALT"),
  )
}

///|
test "Security auditor flags short salts, concealed validity claims, missing typ, and broken sd_hash" {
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
  for finding in report.findings {
    assert_false(finding.message.contains("'short'"))
  }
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
