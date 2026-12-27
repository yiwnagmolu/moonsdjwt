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

///|
test "checked frames validate real objects, arrays, and explicit null values" {
  let claims : Map[String, Json] = {
    "profile": Json::object({ "email": Json::null() }),
    "items": Json::array([Json::object({ "code": Json::string("private") })]),
    "empty": Json::array([]),
  }
  let frame = @moonsdjwt.ClaimFrame::from_claims(
    claims,
    ["profile.email", "items[0].code", "empty[*]"],
    decoys=2,
  )
  assert_eq(frame.decoys, 2)
  assert_eq(frame.array_all.get("empty"), Some(true))
  for
    path in [
      "missing", "profile.emali", "profile.email.child", "profile[0]", "profile[*]",
      "items[1]", "items.code", "items[0].wrong", "empty[0]", "items[*].code", "items[-1]",
      "items[4294967296]", "profile.*", "",
    ] {
    try {
      let _ = @moonsdjwt.ClaimFrame::from_claims(claims, ["profile.email", path])
      fail("expected invalid disclosure path " + path)
    } catch {
      @moonsdjwt.InvalidClaimPath(_) => ()
      err => raise err
    }
  }
  let template = @moonsdjwt.ClaimFrame::from_paths(["optional"])
  assert_eq(template.conceal.get("optional"), Some(true))
  try {
    let _ = @moonsdjwt.ClaimFrame::from_paths(["items[*].code"])
    fail("a wildcard must not silently drop the suffix")
  } catch {
    @moonsdjwt.InvalidClaimPath(_) => ()
    err => raise err
  }
}

///|
test "overlapping selections retain ancestor order without revealing siblings" {
  let (priv_key, pub_key, _, _) = make_test_keys()
  let claims : Map[String, Json] = {
    "user": Json::object({
      "contacts": Json::array([
        Json::object({
          "name": Json::string("Alice"),
          "phone": Json::string("private"),
        }),
      ]),
      "email": Json::string("hidden"),
    }),
  }
  let frame = @moonsdjwt.ClaimFrame::from_claims(claims, [
    "user", "user.email", "user.contacts[*]", "user.contacts[0].name", "user.contacts[0].phone",
  ])
  let issued = @moonsdjwt.issue_sd_jwt(
    claims,
    frame,
    @jws.JwkSigner::new(priv_key),
  )
  let verifier = @jws.JwkVerifier::new(pub_key)
  let wallet = @moonsdjwt.HolderCredential::receive(issued.compact[:], verifier)
  assert_true(wallet.select_disclosures([]).is_empty())
  let leaf = "user.contacts[0].name"
  let minimal = wallet.select_disclosures([leaf, leaf, "user"])
  assert_eq(minimal.length(), 3)
  assert_eq(minimal[0].claim_name, Some("user"))
  assert_eq(minimal[1].claim_name, None)
  assert_eq(minimal[2].claim_name, Some("name"))
  let token = wallet.present([leaf])
  let result = @moonsdjwt.verify_presentation(token[:], verifier)
  assert_true(result.check_claim(leaf, StringEquals("Alice")))
  assert_eq(result.disclosed_count, 3)
  assert_eq(
    result.require_path("user.contacts[0]"),
    Json::object({ "name": Json::string("Alice") }),
  )
  let all = wallet.select_disclosures(["*"])
  assert_eq(all.length(), 5)
  assert_eq(
    wallet.select_disclosures(["user.*", leaf, "user.contacts[*]", "user.*"]),
    all,
  )
  assert_eq(wallet.select_disclosures(["user.contacts[*]", leaf]).length(), 4)
  try {
    let _ = wallet.select_disclosures(["*", "missing"])
    fail("every selector must match even when * is present")
  } catch {
    @moonsdjwt.InvalidClaimPath(_) => ()
    err => raise err
  }
}

///|
test "preview shows plaintext siblings and required parents using original indices" {
  let (priv_key, pub_key, _, _) = make_test_keys()
  let claims : Map[String, Json] = {
    "iss": Json::string("demo"),
    "user": Json::object({
      "role": Json::string("editor"),
      "contacts": Json::array([
        Json::string("private"),
        Json::object({
          "name": Json::string("Alice"),
          "phone": Json::string("hidden"),
        }),
      ]),
    }),
  }
  let leaf = "user.contacts[1].name"
  let frame = @moonsdjwt.ClaimFrame::from_claims(
    claims,
    ["user", "user.contacts[*]", leaf, "user.contacts[1].phone"],
    decoys=2,
  )
  let issued = @moonsdjwt.issue_sd_jwt(
    claims,
    frame,
    @jws.JwkSigner::new(priv_key),
  )
  let verifier = @jws.JwkVerifier::new(pub_key)
  let wallet = @moonsdjwt.HolderCredential::receive(issued.compact[:], verifier)
  let view = wallet.preview([leaf, leaf])
  assert_eq(view.disclosed_paths, ["user", "user.contacts[1]", leaf])
  assert_eq(view.automatic_paths, ["user", "user.contacts[1]"])
  assert_eq(
    Json::object(view.processed_payload),
    Json::object({
      "iss": Json::string("demo"),
      "user": Json::object({
        "role": Json::string("editor"),
        "contacts": Json::array([
          Json::object({ "name": Json::string("Alice") }),
        ]),
      }),
    }),
  )
  assert_eq(wallet.preview([leaf, "user.contacts[*]"]).automatic_paths, ["user"])
  assert_eq(wallet.preview(["user", leaf]).automatic_paths, ["user.contacts[1]"])
  assert_true(wallet.preview(["*"]).automatic_paths.is_empty())
  assert_eq(
    Json::object(wallet.preview([]).processed_payload),
    Json::object({ "iss": Json::string("demo") }),
  )
  try {
    ignore(wallet.preview(["missing"]))
    fail("unknown selector accepted")
  } catch {
    @moonsdjwt.InvalidClaimPath(_) => ()
    err => raise err
  }
  try {
    ignore(wallet.preview([leaf], max_depth=0))
    fail("depth limit ignored")
  } catch {
    @moonsdjwt.MaxDepthExceeded(_) => ()
    err => raise err
  }
  let token = wallet.present([leaf])
  let result = @moonsdjwt.verify_presentation(token[:], verifier)
  assert_eq(
    Json::object(view.processed_payload),
    Json::object(result.processed_payload),
  )
}

///|
test "prepared presentation keeps reviewed paths across edits and key binding" {
  let (priv_key, pub_key, holder, holder_pub) = make_test_keys()
  let claims : Map[String, Json] = {
    "profile": Json::object({
      "name": Json::string("Alice"),
      "email": Json::string("private"),
    }),
    "secret": Json::string("hidden"),
  }
  let frame = @moonsdjwt.ClaimFrame::from_claims(claims, [
    "profile", "profile.name", "profile.email", "secret",
  ])
  let issued = @moonsdjwt.issue_sd_jwt(
    claims,
    frame,
    @jws.JwkSigner::new(priv_key),
    holder_jwk=holder_pub,
    hash_alg=@moonsdjwt.Sha512,
  )
  let verifier = @jws.JwkVerifier::new(pub_key)
  let wallet = @moonsdjwt.HolderCredential::receive(issued.compact[:], verifier)
  let selected = ["profile.name"]
  let expected = wallet.present(selected)
  let prepared = wallet.prepare(selected)
  assert_eq(prepared.preview.disclosed_paths, ["profile", "profile.name"])
  assert_eq(prepared.preview.automatic_paths, ["profile"])
  selected[0] = "*"
  let exported = prepared.present_to_presentation()
  assert_eq(exported.to_compact(), expected)
  exported.disclosures.clear()
  wallet.entries.clear()
  assert_eq(prepared.present(), expected)
  let request : @moonsdjwt.KeyBindingRequest = {
    signer: @jws.JwkSigner::new(holder),
    aud: "shop",
    nonce: "challenge",
    iat: 1700000000L,
  }
  let policy = @moonsdjwt.VerificationPolicy::for_key_binding(
    aud="shop",
    nonce="challenge",
    now=1700000001L,
    max_age_seconds=30L,
  )
  let signed = prepared.present(key_binding=request)
  let result = @moonsdjwt.verify_presentation(signed[:], verifier, policy~)
  assert_true(result.key_binding_verified)
  assert_eq(
    Json::object(result.processed_payload),
    Json::object(prepared.preview.processed_payload),
  )
  let general = prepared
    .present_to_presentation(key_binding=request)
    .to_general_jws_json()
    .stringify()
  let json_result = @moonsdjwt.verify_auto_presentation(
    general[:],
    verifier,
    policy~,
  )
  assert_true(json_result.key_binding_verified)
  assert_eq(
    Json::object(json_result.processed_payload),
    Json::object(result.processed_payload),
  )
}

///|
test "prepared preview reconstructs the original encoded disclosure after decoded edits" {
  let (priv_key, pub_key, _, _) = make_test_keys()
  let claims : Map[String, Json] = {
    "profile": Json::object({ "name": Json::string("Alice") }),
  }
  let issued = @moonsdjwt.issue_sd_jwt(
    claims,
    @moonsdjwt.ClaimFrame::from_claims(claims, ["profile"]),
    @jws.JwkSigner::new(priv_key),
  )
  let verifier = @jws.JwkVerifier::new(pub_key)
  let wallet = @moonsdjwt.HolderCredential::receive(issued.compact[:], verifier)
  guard wallet.entries[0].disclosure.claim_value is Object(obj) else {
    fail("missing profile object")
  }
  obj["name"] = Json::string("edited")
  let prepared = wallet.prepare(["*"])
  assert_eq(
    Json::object(prepared.preview.processed_payload),
    Json::object(claims),
  )
  prepared.preview.processed_payload.clear()
  prepared.preview.disclosed_paths.clear()
  let token = prepared.present()
  let result = @moonsdjwt.verify_presentation(token[:], verifier)
  assert_true(result.check_claim("profile.name", StringEquals("Alice")))
  assert_eq(wallet.prepare([]).present(), wallet.present([]))
}

///|
test "issuer rejects reserved digest fields even outside the disclosure frame" {
  let (priv_key, _, _, _) = make_test_keys()
  let signer = @jws.JwkSigner::new(priv_key)
  let reserved = Json::object({ "_sd": Json::array([]) })
  for
    claims in [
      { "clear": reserved },
      { "items": Json::array([Json::array([reserved])]) },
    ] {
    try {
      let _ = @moonsdjwt.issue_sd_jwt(
        claims,
        @moonsdjwt.ClaimFrame::from_paths(["items[0].code"]),
        signer,
      )
      fail("unexpected nested reserved key")
    } catch {
      @moonsdjwt.ReservedClaimName("_sd") => ()
      err => raise err
    }
  }
}
