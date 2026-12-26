///|
fn make_test_keys() -> (
  @jws.PrivateJwk,
  @jws.PublicJwk,
  @jws.PrivateJwk,
  @jws.PublicJwk,
) raise @jws.JwsError {
  let issuer_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"yfqp2EW6dRZrXCFXZrHWk05Qw9s26JsSe4piKxIPZyE\"}"[:],
  )
  let holder_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"}"[:],
  )
  (issuer_priv, issuer_priv.to_public(), holder_priv, holder_priv.to_public())
}

///|
fn sign_kb(
  holder_signer : &@jws.Signer,
  sd_alg : @moonsdjwt.HashAlg,
  issuer_jwt : String,
  disclosures : Array[@moonsdjwt.Disclosure],
  aud~ : Json = Json::string("https://verifier.example.org"),
  nonce~ : Json = Json::string("n-123"),
  iat~ : Json = Json::number(1700000100.0),
  typ~ : String = "kb+jwt",
) -> String raise @jws.JwsError {
  let sd_hash = @moonsdjwt.compute_presentation_sd_hash(
    sd_alg, issuer_jwt, disclosures,
  )
  let payload : Map[String, Json] = {
    "iat": iat,
    "aud": aud,
    "nonce": nonce,
    "sd_hash": Json::string(sd_hash),
  }
  @jws.sign_compact_jws(payload, holder_signer, typ~)
}

///|
test "RFC 9901 Section 7.1 & 7.3 positive and security-rejection suite" {
  let (iss_priv, iss_pub, hold_priv, hold_pub) = make_test_keys()
  let iss_signer = @jws.JwkSigner::new(iss_priv)
  let iss_verifier = @jws.JwkVerifier::new(iss_pub)
  let hold_signer = @jws.JwkSigner::new(hold_priv)

  let d_given = @moonsdjwt.Disclosure::new_property(
    salt="salt-given-123456",
    name="given_name",
    value=Json::string("Alice"),
  )
  let d_arr0 = @moonsdjwt.Disclosure::new_element(
    salt="salt-arr-1234567",
    value=Json::string("DE"),
  )
  let decoys = "decoyDigestPlaceholder0001"
  let payload : Map[String, Json] = {
    "iss": Json::string("https://issuer.example"),
    "iat": Json::number(1700000000.0),
    "exp": Json::number(1800000000.0),
    "_sd_alg": Json::string("sha-256"),
    "_sd": Json::array([
      Json::string(d_given.digest(@moonsdjwt.Sha256)),
      Json::string(decoys),
    ]),
    "nationalities": Json::array([
      Json::object({ "...": Json::string(d_arr0.digest(@moonsdjwt.Sha256)) }),
      Json::object({ "...": Json::string("undisclosedArrayElemDigest") }),
    ]),
    "cnf": Json::object({ "jwk": hold_pub.to_json() }),
  }
  let jwt = @jws.sign_compact_jws(payload, iss_signer, typ="example+sd-jwt")
  let kb = sign_kb(hold_signer, @moonsdjwt.Sha256, jwt, [d_given, d_arr0])
  let compact_kb = jwt + "~" + d_given.encoded + "~" + d_arr0.encoded + "~" + kb

  // 1. Valid SD-JWT+KB succeeds with full policy
  let policy : @moonsdjwt.VerificationPolicy = {
    ..@moonsdjwt.VerificationPolicy::default(),
    require_key_binding: true,
    expected_aud: Some("https://verifier.example.org"),
    expected_nonce: Some("n-123"),
    expected_typ: Some("example+sd-jwt"),
    now: Some(1700000200L),
    kb_max_age_seconds: Some(300L),
    required_claims: ["iss", "given_name"],
  }
  let res = @moonsdjwt.verify_presentation(compact_kb[:], iss_verifier, policy~)
  assert_true(res.key_binding_verified)
  assert_eq(res.disclosed_count, 2)
  assert_eq(res.decoy_or_undisclosed_count, 2)
  assert_eq(
    res.processed_payload.get("given_name"),
    Some(Json::string("Alice")),
  )
  assert_eq(
    res.processed_payload.get("nationalities"),
    Some(Json::array([Json::string("DE")])),
  )
  assert_false(res.processed_payload.contains("_sd"))
  assert_false(res.processed_payload.contains("_sd_alg"))

  // 2. Stripped KB-JWT must be rejected when policy requires Key Binding (§9.5)
  let bare_compact = jwt + "~" + d_given.encoded + "~" + d_arr0.encoded + "~"
  let mut got_err : @moonsdjwt.SdJwtError? = None
  try {
    let _ = @moonsdjwt.verify_presentation(
      bare_compact[:],
      iss_verifier,
      policy~,
    )
  } catch {
    err => got_err = Some(err)
  }
  assert_eq(got_err, Some(@moonsdjwt.KeyBindingRequired))

  // 3. Tampered sd_hash (e.g., dropped disclosure without updating kb_jwt) -> SdHashMismatch
  let truncated_with_old_kb = jwt + "~" + d_given.encoded + "~" + kb
  got_err = None
  try {
    let _ = @moonsdjwt.verify_presentation(
      truncated_with_old_kb[:],
      iss_verifier,
      policy~,
    )
  } catch {
    err => got_err = Some(err)
  }
  assert_eq(got_err, Some(@moonsdjwt.SdHashMismatch))

  // 4. Wrong KB typ header -> InvalidKbHeaderTyp
  let bad_typ_kb = sign_kb(
    hold_signer,
    @moonsdjwt.Sha256,
    jwt,
    [d_given],
    typ="JWT",
  )
  got_err = None
  try {
    let _ = @moonsdjwt.verify_presentation(
      (jwt + "~" + d_given.encoded + "~" + bad_typ_kb)[:],
      iss_verifier,
      policy~,
    )
  } catch {
    err => got_err = Some(err)
  }
  assert_eq(got_err, Some(@moonsdjwt.InvalidKbHeaderTyp("JWT")))

  // 5. Non-string KB aud (array) -> InvalidKbClaim (§4.3)
  let arr_aud_kb = sign_kb(
    hold_signer,
    @moonsdjwt.Sha256,
    jwt,
    [d_given],
    aud=Json::array([Json::string("https://verifier.example.org")]),
  )
  got_err = None
  try {
    let _ = @moonsdjwt.verify_presentation(
      (jwt + "~" + d_given.encoded + "~" + arr_aud_kb)[:],
      iss_verifier,
      policy~,
    )
  } catch {
    err => got_err = Some(err)
  }
  assert_true(got_err is Some(@moonsdjwt.InvalidKbClaim(_)))

  // 6. Expired token on `exp` -> TokenExpired
  let expired_policy = {
    ..policy,
    now: Some(1800000001L),
    kb_max_age_seconds: None,
  }
  got_err = None
  try {
    let _ = @moonsdjwt.verify_presentation(
      compact_kb[:],
      iss_verifier,
      policy=expired_policy,
    )
  } catch {
    err => got_err = Some(err)
  }
  assert_true(got_err is Some(@moonsdjwt.TokenExpired(_)))

  // 7. Missing required claim when undisclosed -> MissingRequiredClaim (§9.7)
  let bare_policy : @moonsdjwt.VerificationPolicy = {
    ..@moonsdjwt.VerificationPolicy::default(),
    required_claims: ["given_name"],
  }
  got_err = None
  try {
    let _ = @moonsdjwt.verify_presentation(
      (jwt + "~")[:],
      iss_verifier,
      policy=bare_policy,
    )
  } catch {
    err => got_err = Some(err)
  }
  assert_eq(got_err, Some(@moonsdjwt.MissingRequiredClaim("given_name")))

  // 8. Unreferenced extra disclosure -> UnreferencedDisclosure (§7.1 Step 5)
  let extra_d = @moonsdjwt.Disclosure::new_property(
    salt="extra-salt",
    name="role",
    value=Json::string("admin"),
  )
  got_err = None
  try {
    let _ = @moonsdjwt.verify_presentation(
      (jwt + "~" + extra_d.encoded + "~")[:],
      iss_verifier,
    )
  } catch {
    err => got_err = Some(err)
  }
  assert_true(got_err is Some(@moonsdjwt.UnreferencedDisclosure(_)))
}

///|
test "RFC 9901 structural invariants: nested _sd_alg, sibling collision, duplicate digest, dots object, arity mismatch" {
  let (iss_priv, iss_pub, _, _) = make_test_keys()
  let signer = @jws.JwkSigner::new(iss_priv)
  let verifier = @jws.JwkVerifier::new(iss_pub)

  // A. Nested _sd_alg in sub-object -> NestedSdAlg
  let nested_alg_jwt = @jws.sign_compact_jws(
    {
      "sub": Json::string("u1"),
      "nested": Json::object({ "_sd_alg": Json::string("sha-256") }),
    },
    signer,
  )
  let mut err_seen : @moonsdjwt.SdJwtError? = None
  try {
    let _ = @moonsdjwt.verify_presentation((nested_alg_jwt + "~")[:], verifier)
  } catch {
    e => err_seen = Some(e)
  }
  assert_eq(err_seen, Some(@moonsdjwt.NestedSdAlg))

  // B. Duplicate claim name (plaintext + disclosed sibling) -> DuplicateClaimName
  let d_sub = @moonsdjwt.Disclosure::new_property(
    salt="salt-dup",
    name="sub",
    value=Json::string("spoof"),
  )
  let dup_claim_jwt = @jws.sign_compact_jws(
    {
      "sub": Json::string("real"),
      "_sd": Json::array([Json::string(d_sub.digest(@moonsdjwt.Sha256))]),
    },
    signer,
  )
  err_seen = None
  try {
    let _ = @moonsdjwt.verify_presentation(
      (dup_claim_jwt + "~" + d_sub.encoded + "~")[:],
      verifier,
    )
  } catch {
    e => err_seen = Some(e)
  }
  assert_eq(err_seen, Some(@moonsdjwt.DuplicateClaimName("sub")))

  // C. Duplicate digest across payload (even decoy!) -> DuplicateDigest
  let dup_dig_jwt = @jws.sign_compact_jws(
    { "_sd": Json::array([Json::string("same"), Json::string("same")]) },
    signer,
  )
  err_seen = None
  try {
    let _ = @moonsdjwt.verify_presentation((dup_dig_jwt + "~")[:], verifier)
  } catch {
    e => err_seen = Some(e)
  }
  assert_eq(err_seen, Some(@moonsdjwt.DuplicateDigest("same")))

  // D. Array "..." object with extra keys -> InvalidDotsObject
  let bad_dots_jwt = @jws.sign_compact_jws(
    {
      "arr": Json::array([
        Json::object({ "...": Json::string("abc"), "extra": Json::number(1.0) }),
      ]),
    },
    signer,
  )
  err_seen = None
  try {
    let _ = @moonsdjwt.verify_presentation((bad_dots_jwt + "~")[:], verifier)
  } catch {
    e => err_seen = Some(e)
  }
  assert_true(err_seen is Some(@moonsdjwt.InvalidDotsObject(_)))

  // E. 2-element array disclosure referenced inside object _sd -> InvalidDisclosureFormat
  let elem_d = @moonsdjwt.Disclosure::new_element(
    salt="salt-e",
    value=Json::string("x"),
  )
  let arity_obj_jwt = @jws.sign_compact_jws(
    { "_sd": Json::array([Json::string(elem_d.digest(@moonsdjwt.Sha256))]) },
    signer,
  )
  err_seen = None
  try {
    let _ = @moonsdjwt.verify_presentation(
      (arity_obj_jwt + "~" + elem_d.encoded + "~")[:],
      verifier,
    )
  } catch {
    e => err_seen = Some(e)
  }
  assert_true(err_seen is Some(@moonsdjwt.InvalidDisclosureFormat(_)))

  // F. 3-element object disclosure referenced inside array -> InvalidDisclosureFormat
  let prop_d = @moonsdjwt.Disclosure::new_property(
    salt="salt-p",
    name="k",
    value=Json::string("v"),
  )
  let arity_arr_jwt = @jws.sign_compact_jws(
    {
      "arr": Json::array([
        Json::object({ "...": Json::string(prop_d.digest(@moonsdjwt.Sha256)) }),
      ]),
    },
    signer,
  )
  err_seen = None
  try {
    let _ = @moonsdjwt.verify_presentation(
      (arity_arr_jwt + "~" + prop_d.encoded + "~")[:],
      verifier,
    )
  } catch {
    e => err_seen = Some(e)
  }
  assert_true(err_seen is Some(@moonsdjwt.InvalidDisclosureFormat(_)))

  // G. Normal object containing "..." -> ReservedClaimName("...")
  let obj_dots_jwt = @jws.sign_compact_jws(
    { "...": Json::string("not-in-array") },
    signer,
  )
  err_seen = None
  try {
    let _ = @moonsdjwt.verify_presentation((obj_dots_jwt + "~")[:], verifier)
  } catch {
    e => err_seen = Some(e)
  }
  assert_eq(err_seen, Some(@moonsdjwt.ReservedClaimName("...")))
}

///|
test "verify_auto_presentation handles Compact, Flattened, and multi-signature General JWS JSON" {
  let (iss1_priv, iss1_pub, hold_priv, hold_pub) = make_test_keys()
  let iss2_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"ySg34L710eh4XvBdE980DVvFgs7cm8ATPgSfC9V4XN8\",\"kid\":\"iss-ed-2\"}"[:],
  )
  let iss1_signer = @jws.JwkSigner::new(iss1_priv)
  let iss2_signer = @jws.JwkSigner::new(iss2_priv)
  let iss1_verifier = @jws.JwkVerifier::new(iss1_pub)
  let iss2_verifier = @jws.JwkVerifier::new(iss2_priv.to_public())
  let hold_signer = @jws.JwkSigner::new(hold_priv)

  let d_role = @moonsdjwt.Disclosure::new_property(
    salt="multi-sig-salt-16b",
    name="role",
    value=Json::string("reviewer"),
  )
  let payload : Map[String, Json] = {
    "iss": Json::string("https://multi-issuer.example"),
    "sub": Json::string("u-multi"),
    "_sd_alg": Json::string("sha-256"),
    "_sd": Json::array([Json::string(d_role.digest(@moonsdjwt.Sha256))]),
    "cnf": Json::object({ "jwk": hold_pub.to_json() }),
  }
  let jwt1 = @jws.sign_compact_jws(payload, iss1_signer, typ="example+sd-jwt")
  let jwt2 = @jws.sign_compact_jws(payload, iss2_signer, typ="example+sd-jwt")
  let jws1 = @jws.parse_compact_jws(jwt1[:])
  let jws2 = @jws.parse_compact_jws(jwt2[:])

  let kb1 = sign_kb(hold_signer, @moonsdjwt.Sha256, jwt1, [d_role])
  let compact = jwt1 + "~" + d_role.encoded + "~" + kb1
  let flattened_str = @moonsdjwt.parse_compact_presentation(compact[:])
    .to_flattened_jws_json()
    .stringify()

  // Note: sig[1] KB-JWT binds to issuer_jwt projected for signature_index=1 (RFC 9901 §8.1).
  let kb2 = sign_kb(hold_signer, @moonsdjwt.Sha256, jwt2, [d_role])
  let gen_for_0 : @moonsdjwt.SdJwtJsonSerialization = {
    payload_b64: jws1.raw_payload,
    signatures: [
      {
        protected_b64: jws1.raw_protected,
        signature_b64: jws1.raw_signature,
        header: None,
      },
      {
        protected_b64: jws2.raw_protected,
        signature_b64: jws2.raw_signature,
        header: None,
      },
    ],
    disclosures: [d_role],
    kb_jwt: Some(kb1),
  }
  let gen_for_1 : @moonsdjwt.SdJwtJsonSerialization = {
    ..gen_for_0,
    kb_jwt: Some(kb2),
  }

  let policy : @moonsdjwt.VerificationPolicy = {
    ..@moonsdjwt.VerificationPolicy::default(),
    require_key_binding: true,
    expected_aud: Some("https://verifier.example.org"),
    expected_nonce: Some("n-123"),
    expected_typ: Some("example+sd-jwt"),
  }

  let v_compact = @moonsdjwt.verify_auto_presentation(
    compact[:],
    iss1_verifier,
    policy~,
  )
  let v_flat = @moonsdjwt.verify_auto_presentation(
    flattened_str[:],
    iss1_verifier,
    policy~,
  )
  let v_sig0 = @moonsdjwt.verify_auto_presentation(
    gen_for_0.to_general_jws_json().stringify()[:],
    iss1_verifier,
    signature_index=0,
    policy~,
  )
  let v_sig1 = @moonsdjwt.verify_auto_presentation(
    gen_for_1.to_general_jws_json().stringify()[:],
    iss2_verifier,
    signature_index=1,
    policy~,
  )
  assert_eq(
    v_compact.processed_payload.get("role"),
    Some(Json::string("reviewer")),
  )
  assert_eq(v_flat.issuer_alg, "ES256")
  assert_eq(v_sig0.issuer_alg, "ES256")
  assert_eq(v_sig1.issuer_alg, "EdDSA")

  // signature_index != 0 on Compact MUST fail cleanly
  let mut compact_idx_err : @moonsdjwt.SdJwtError? = None
  try {
    let _ = @moonsdjwt.verify_auto_presentation(
      compact[:],
      iss1_verifier,
      signature_index=1,
      policy~,
    )
  } catch {
    e => compact_idx_err = Some(e)
  }
  assert_true(
    compact_idx_err is Some(@moonsdjwt.InvalidJwsJsonSerialization(_)),
  )

  // Mismatched verifier on signature_index=1 MUST fail signature verification
  let mut wrong_key_err : @moonsdjwt.SdJwtError? = None
  try {
    let _ = @moonsdjwt.verify_auto_presentation(
      gen_for_1.to_general_jws_json().stringify()[:],
      iss1_verifier,
      signature_index=1,
      policy~,
    )
  } catch {
    e => wrong_key_err = Some(e)
  }
  assert_true(wrong_key_err is Some(@moonsdjwt.SignatureInvalid(_)))
}

///|
test "require_path reads only verified claims and indexes the reconstructed array" {
  let (priv_key, pub_key, _, _) = make_test_keys()
  let claims : Map[String, Json] = {
    "age": Json::object({
      "18": Json::boolean(true),
      "65": Json::boolean(false),
    }),
    "age.65": Json::boolean(true),
    "entries": Json::array([
      Json::object({ "code": Json::string("hidden") }),
      Json::object({ "code": Json::string("shown") }),
    ]),
    "optional": Json::null(),
  }
  let frame = @moonsdjwt.ClaimFrame::from_paths([
    "age", "age.18", "age.65", "entries[*]",
  ])
  let issued = @moonsdjwt.issue_sd_jwt(
    claims,
    frame,
    @jws.JwkSigner::new(priv_key),
  )
  let verifier = @jws.JwkVerifier::new(pub_key)
  let wallet = @moonsdjwt.HolderCredential::receive(issued.compact[:], verifier)
  let partial = wallet.present(["age.18", "entries[1]"])
  let result = @moonsdjwt.verify_presentation(partial[:], verifier)
  assert_true(result.require_path("age.18") is True)
  assert_true(result.require_path("optional") is Null)
  assert_true(result.require_path("entries[0].code") is String("shown"))
  for
    path in [
      "age.65", "entries[1]", "age[0]", "age.18.extra", "optional.x", "entries[2147483647]",
    ] {
    try {
      let _ = result.require_path(path)
      fail("expected missing claim for " + path)
    } catch {
      @moonsdjwt.MissingRequiredClaim(p) => assert_eq(p, path)
      err => raise err
    }
  }
  for
    path in [
      "", "*", "age.*", ".age", "age.", "entries[*]", "entries[-1]", "entries[4294967296]",
      "a..b", "age]", "missing.*",
    ] {
    try {
      let _ = result.require_path(path)
      fail("expected invalid path for " + path)
    } catch {
      @moonsdjwt.InvalidClaimPath(_) => ()
      err => raise err
    }
  }
}

///|
test "issuance rejects array index overflow" {
  try {
    let _ = @moonsdjwt.ClaimFrame::from_paths(["items[4294967296]"])
    fail("out-of-range index should not wrap to zero")
  } catch {
    @moonsdjwt.InvalidClaimPath(_) => ()
    err => raise err
  }
}

///|
test "claim checks use exact strings and only disclosed array members" {
  let (priv_key, pub_key, _, _) = make_test_keys()
  let claims : Map[String, Json] = {
    "tools": Json::array([Json::string("fs.read"), Json::string("db.query")]),
    "scope": Json::object({
      "name": Json::string("数据 分析"),
      "active": Json::boolean(true),
      "optional": Json::null(),
    }),
    "mixed": Json::array([
      Json::number(1.0),
      Json::array([Json::string("nested")]),
      Json::string("ok"),
    ]),
  }
  let issued = @moonsdjwt.issue_sd_jwt(
    claims,
    @moonsdjwt.ClaimFrame::from_paths(["tools[*]"]),
    @jws.JwkSigner::new(priv_key),
  )
  let verifier = @jws.JwkVerifier::new(pub_key)
  let wallet = @moonsdjwt.HolderCredential::receive(issued.compact[:], verifier)
  let partial = wallet.present(["tools[1]"])
  let result = @moonsdjwt.verify_presentation(partial[:], verifier)
  assert_true(result.check_claim("tools", ContainsString("db.query")))
  assert_true(result.check_claim("tools[0]", StringEquals("db.query")))
  for rejected in ["fs.read", "query", "db.QUERY", "db.query ", "db.*"] {
    assert_false(result.check_claim("tools", ContainsString(rejected)))
  }
  assert_true(result.check_claim("scope.name", StringEquals("数据 分析")))
  assert_false(
    result.check_claim("scope.name", ContainsString("数据 分析")),
  )
  assert_true(result.check_claim("scope.optional", Present))
  assert_true(result.check_claim("scope.active", IsTrue))
  assert_false(result.check_claim("scope.active", StringEquals("true")))
  assert_false(result.check_claim("tools", StringEquals("db.query")))
  assert_false(result.check_claim("mixed", ContainsString("1")))
  assert_false(result.check_claim("mixed", ContainsString("nested")))
  assert_true(result.check_claim("mixed", ContainsString("ok")))
  let empty = wallet.present([])
  let none = @moonsdjwt.verify_presentation(empty[:], verifier)
  assert_false(none.check_claim("tools", ContainsString("db.query")))
}

///|
test "issuer clock leeway includes nbf and excludes exp at the adjusted boundaries" {
  let (priv_key, pub_key, _, _) = make_test_keys()
  let token = @moonsdjwt.issue_sd_jwt(
      { "nbf": Json::number(100.0), "exp": Json::number(200.0) },
      @moonsdjwt.ClaimFrame::new(),
      @jws.JwkSigner::new(priv_key),
    ).compact
  let verifier = @jws.JwkVerifier::new(pub_key)
  for
    (now, skew, expected) in [
      (97L, 2L, "early"),
      (98L, 2L, "ok"),
      (100L, 0L, "ok"),
      (200L, 0L, "expired"),
      (201L, 2L, "ok"),
      (202L, 2L, "expired"),
      (9223372036854775807L, 9223372036854775807L, "ok"),
    ] {
    let policy = {
      ..@moonsdjwt.VerificationPolicy::default(),
      now: Some(now),
      leeway_seconds: skew,
    }
    let actual = try {
      let _ = @moonsdjwt.verify_presentation(token[:], verifier, policy~)
      "ok"
    } catch {
      @moonsdjwt.TokenNotYetValid(_) => "early"
      @moonsdjwt.TokenExpired(_) => "expired"
      err => raise err
    }
    assert_eq(actual, expected)
  }
}

///|
test "strict binding policy checks clock skew and age without signed overflow" {
  let (priv_key, pub_key, holder_priv, holder_pub) = make_test_keys()
  let token = @moonsdjwt.issue_sd_jwt(
    { "iss": Json::string("issuer") },
    @moonsdjwt.ClaimFrame::new(),
    @jws.JwkSigner::new(priv_key),
    holder_jwk=holder_pub,
  )
  let verifier = @jws.JwkVerifier::new(pub_key)
  let wallet = @moonsdjwt.HolderCredential::receive(token.compact[:], verifier)
  let bound = wallet.present([], key_binding={
    signer: @jws.JwkSigner::new(holder_priv),
    aud: "shop",
    nonce: "challenge",
    iat: -1L,
  })
  let policy = @moonsdjwt.VerificationPolicy::for_key_binding(
    aud="shop",
    nonce="challenge",
    now=0L,
    max_age_seconds=10L,
    leeway_seconds=2L,
  )
  assert_true(policy.require_key_binding)
  assert_eq(policy.expected_aud, Some("shop"))
  assert_eq(policy.expected_nonce, Some("challenge"))
  for
    (now, age, skew, expected) in [
      (-4L, 10L, 2L, "future"),
      (-3L, 10L, 2L, "ok"),
      (11L, 10L, 2L, "ok"),
      (12L, 10L, 2L, "expired"),
      (9223372036854775807L, 10L, 0L, "expired"),
      (9223372036854775807L, 9223372036854775807L, 1L, "ok"),
    ] {
    let actual = try {
      let result = @moonsdjwt.verify_presentation(bound[:], verifier, policy={
        ..policy,
        now: Some(now),
        kb_max_age_seconds: Some(age),
        leeway_seconds: skew,
      })
      assert_true(result.key_binding_verified)
      "ok"
    } catch {
      @moonsdjwt.InvalidKbClaim(_) => "future"
      @moonsdjwt.TokenExpired(_) => "expired"
      err => raise err
    }
    assert_eq(actual, expected)
  }
}

///|
test "invalid timing policies and out-of-range issuer dates are rejected" {
  let (priv_key, pub_key, _, _) = make_test_keys()
  let token = @moonsdjwt.issue_sd_jwt(
      { "exp": Json::number(1.0e30) },
      @moonsdjwt.ClaimFrame::new(),
      @jws.JwkSigner::new(priv_key),
    ).compact
  let verifier = @jws.JwkVerifier::new(pub_key)
  let base = @moonsdjwt.VerificationPolicy::default()
  for
    policy in [
      { ..base, leeway_seconds: -1L, now: Some(0L), },
      { ..base, leeway_seconds: 1L, },
      { ..base, kb_max_age_seconds: Some(-1L), now: Some(0L), },
      { ..base, kb_max_age_seconds: Some(30L), },
    ] {
    try {
      let _ = @moonsdjwt.verify_presentation(token[:], verifier, policy~)
      fail("expected a policy error")
    } catch {
      @moonsdjwt.InvalidVerificationPolicy(_) => ()
      err => raise err
    }
  }
  try {
    let _ = @moonsdjwt.verify_presentation(token[:], verifier, policy={
      ..base,
      now: Some(0L),
    })
    fail("an out-of-range timestamp must not be converted to Int64")
  } catch {
    @moonsdjwt.InvalidJson(_) => ()
    err => raise err
  }
}
