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
