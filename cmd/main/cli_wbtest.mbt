///|
test "CLI issue -> present -> verify -> audit -> inspect dispatch" {
  let iss_priv = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE\"}"
  let iss_pub = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y\",\"y\":\"eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk\"}"
  let hold_priv = "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"}"
  let hold_pub = "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}"
  let claims = "{\"iss\":\"https://issuer.example\",\"sub\":\"u1\",\"given_name\":\"Alice\",\"email\":\"alice@example.com\"}"

  let issued_res = run_cli_args(
    [
      "issue", "--claims", claims, "--disclose", "given_name,email", "--decoys",
      "1", "--issuer-jwk", iss_priv, "--holder-jwk", hold_pub, "--typ", "example+sd-jwt",
      "--seed", "cli-seed",
    ][:],
  )
  assert_eq(issued_res.exit_code, 0)
  let unchecked = run_cli_args(["preview", issued_res.stdout][:])
  assert_eq(unchecked.exit_code, 0)
  assert_true(unchecked.stdout.contains("NOT CHECKED"))
  assert_false(unchecked.stdout.contains("Alice"))
  for cmd in ["preview", "present"] {
    let wrong = run_cli_args(
      [cmd, issued_res.stdout, "--issuer-jwk", hold_pub][:],
    )
    assert_eq(wrong.exit_code, 1)
    assert_eq(wrong.stdout, "")
    for
      flags in [
        ["--issuer-jwk", "{}"],
        ["--select", "given_name,"],
        ["--select", ""],
        ["--select", "given_name", "--select", "email"],
        ["--aud", "merchant"],
      ] {
      let invalid = run_cli_args([cmd, issued_res.stdout, ..flags][:])
      assert_eq(invalid.exit_code, 2)
      assert_eq(invalid.stdout, "")
    }
  }
  assert_eq(
    run_cli_args(["preview", issued_res.stdout, "--holder-jwk", hold_priv][:]).exit_code,
    2,
  )
  assert_eq(
    run_cli_args(["preview", issued_res.stdout, "--select", "missing"][:]).exit_code,
    1,
  )

  let pres_res = run_cli_args(
    [
      "present",
      issued_res.stdout,
      "--select",
      "given_name",
      "--holder-jwk",
      hold_priv,
      "--aud",
      "https://rp.example",
      "--nonce",
      "n1",
      "--iat",
      "1700000000",
    ][:],
  )
  assert_eq(pres_res.exit_code, 0)

  let verify_res = run_cli_args(
    [
      "verify",
      pres_res.stdout,
      "--issuer-jwk",
      iss_pub,
      "--require-kb",
      "--aud",
      "https://rp.example",
      "--nonce",
      "n1",
      "--json",
    ][:],
  )
  assert_eq(verify_res.exit_code, 0)
  assert_true(verify_res.stdout.contains("\"given_name\": \"Alice\""))
  assert_false(verify_res.stdout.contains("alice@example.com"))

  let audit_res = run_cli_args(
    ["audit", pres_res.stdout, "--strict", "--json"][:],
  )
  assert_eq(audit_res.exit_code, 0)

  let inspect_res = run_cli_args(["inspect", pres_res.stdout, "--json"][:])
  assert_eq(inspect_res.exit_code, 0)
  assert_true(inspect_res.stdout.contains("\"has_key_binding\": true"))

  let help_res = run_cli_args(["--help"][:])
  assert_eq(help_res.exit_code, 0)
  assert_true(help_res.stdout.contains("Usage:"))

  let empty_res = run_cli_args([][:])
  assert_eq(empty_res.exit_code, 2)

  let bad_cmd = run_cli_args(["typo"][:])
  assert_eq(bad_cmd.exit_code, 2)
}

///|
test "audit summary omits input data on success, strict failure and invalid input" {
  let issued = run_cli_args(
    [
      "issue", "--claims", "{\"iss\":\"private-issuer\",\"email\":\"private@example.com\"}",
      "--disclose", "email", "--typ", "JWT", "--format", "general", "--issuer-jwk",
      "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE\"}",
    ][:],
  )
  assert_eq(issued.exit_code, 0)
  let normal = run_cli_args(["audit", issued.stdout, "--summary"][:])
  let strict = run_cli_args(
    ["audit", issued.stdout, "--strict", "--json", "--summary"][:],
  )
  assert_eq(normal.exit_code, 0)
  assert_eq(strict.exit_code, 1)
  assert_eq(normal.stdout, strict.stdout)
  assert_true(strict.stdout.contains("RFC9901-S9.11-GENERIC-TYP"))
  assert_true(strict.stdout.contains("\"warning_count\": 1"))
  for
    field in [
      "private", "email", "salt", "digest", "message", "processed_payload", "issuer_typ",
    ] {
    assert_false(strict.stdout.contains(field))
  }
  for
    args in [
      ["audit", "private", "--summary"],
      ["audit", "extra", "private", "--summary"],
    ] {
    let rejected = run_cli_args(args[:])
    assert_true(rejected.exit_code != 0)
    assert_eq(rejected.stdout, "")
    assert_false(rejected.stderr.contains("private"))
  }
}

///|
test "CLI disclosure limit counts required parents once and rejects before signing" {
  let issued = run_cli_args(
    [
      "issue", "--claims", "{\"iss\":\"demo\",\"age\":{\"adult\":true},\"email\":\"private\"}",
      "--disclose", "age,age.adult,email", "--decoys", "2", "--issuer-jwk", "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE\"}",
    ][:],
  )
  assert_eq(issued.exit_code, 0)
  for cmd in ["preview", "present"] {
    let args = [cmd, issued.stdout, "--max-disclosures"]
    assert_eq(run_cli_args([..args, "0"][:]).exit_code, 0)
    assert_eq(
      run_cli_args([..args, "2", "--select", "age,age.adult,age.adult"][:]).exit_code,
      0,
    )
    let over = run_cli_args([..args, "1", "--select", "age.adult", "--json"][:])
    assert_eq(over.exit_code, 1)
    assert_eq(over.stdout, "")
    assert_true(over.stderr.contains("2 disclosures"))
    assert_eq(run_cli_args([..args, "2", "--select", "*"][:]).exit_code, 1)
    for bad in ["-1", "2147483648", "bad", "1.5"] {
      assert_eq(run_cli_args([..args, bad][:]).exit_code, 2)
    }
    assert_eq(
      run_cli_args([..args, "0", "--max-disclosures", "3"][:]).exit_code,
      2,
    )
  }
  let blocked = run_cli_args(
    [
      "present",
      issued.stdout,
      "--select",
      "*",
      "--max-disclosures",
      "0",
      "--holder-jwk",
      "{}",
    ][:],
  )
  assert_eq(blocked.exit_code, 1)
  assert_true(blocked.stderr.contains("--max-disclosures"))
}

///|
test "CLI --version, --format flattened/general JWS JSON, and JWKS verification" {
  let ver_res = run_cli_args(["--version"][:])
  assert_eq(ver_res.exit_code, 0)
  assert_true(ver_res.stdout.has_prefix("moonsdjwt "))

  let iss_priv = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE\",\"kid\":\"iss-ec-1\"}"
  let iss_pub_other = "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"kid\":\"other-key\"}"
  let iss_pub_ec = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y\",\"y\":\"eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk\",\"kid\":\"iss-ec-1\"}"
  let jwks = "{\"keys\":[" + iss_pub_other + "," + iss_pub_ec + "]}"
  let hold_priv = "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\",\"kid\":\"hold-ed-1\"}"
  let hold_pub = "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"kid\":\"hold-ed-1\"}"
  let claims = "{\"iss\":\"https://issuer.example\",\"sub\":\"u2\",\"given_name\":\"Bob\",\"email\":\"bob@example.com\"}"

  let flat_issue = run_cli_args(
    [
      "issue", "--claims", claims, "--disclose", "given_name,email", "--decoys",
      "1", "--issuer-jwk", iss_priv, "--holder-jwk", hold_pub, "--typ", "example+sd-jwt",
      "--format", "flattened", "--seed", "jws-json-seed",
    ][:],
  )
  assert_eq(flat_issue.exit_code, 0)
  assert_true(flat_issue.stdout.contains("\"protected\""))
  assert_true(flat_issue.stdout.contains("\"disclosures\""))
  let preview = run_cli_args(
    [
      "preview",
      flat_issue.stdout,
      "--issuer-jwks",
      jwks,
      "--select",
      "given_name",
      "--json",
    ][:],
  )
  assert_eq(preview.exit_code, 0)
  assert_true(preview.stdout.contains("\"issuer_signature_verified\": true"))
  assert_true(preview.stdout.contains("\"given_name\": \"Bob\""))
  assert_false(preview.stdout.contains("bob@example.com"))

  let gen_pres = run_cli_args(
    [
      "present",
      flat_issue.stdout,
      "--issuer-jwk",
      iss_pub_ec,
      "--select",
      "given_name",
      "--holder-jwk",
      hold_priv,
      "--aud",
      "https://rp.example",
      "--nonce",
      "json-n1",
      "--iat",
      "1735000000",
      "--format",
      "general",
    ][:],
  )
  assert_eq(gen_pres.exit_code, 0)
  assert_true(gen_pres.stdout.contains("\"signatures\""))
  assert_true(gen_pres.stdout.contains("\"kb_jwt\""))

  let verify_jwks = run_cli_args(
    [
      "verify",
      gen_pres.stdout,
      "--issuer-jwk",
      jwks,
      "--require-kb",
      "--aud",
      "https://rp.example",
      "--nonce",
      "json-n1",
      "--json",
    ][:],
  )
  assert_eq(verify_jwks.exit_code, 0)
  assert_true(verify_jwks.stdout.contains("\"given_name\": \"Bob\""))
  assert_false(verify_jwks.stdout.contains("bob@example.com"))

  let audit_json = run_cli_args(
    ["audit", gen_pres.stdout, "--strict", "--json"][:],
  )
  assert_eq(audit_json.exit_code, 0)
  assert_true(audit_json.stdout.contains("\"format\": \"jws-json\""))

  let bad_fmt = run_cli_args(
    ["issue", "--claims", claims, "--issuer-jwk", iss_priv, "--format", "cbor"][:],
  )
  assert_eq(bad_fmt.exit_code, 2)
}

///|
test "CLI --signature-index multi-signature JWS JSON and inspect disclosed paths" {
  let iss1_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE\",\"kid\":\"iss-1\"}"[:],
  )
  let iss2_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"ySg34L710eh4XvBdE980DVvFgs7cm8ATPgSfC9V4XN8\",\"kid\":\"iss-2\"}"[:],
  )
  let hold_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"}"[:],
  )
  let s1 = @jws.JwkSigner::new(iss1_priv)
  let s2 = @jws.JwkSigner::new(iss2_priv)
  let d = @sdjwt.Disclosure::new_property(
    salt="multi-sig-cli-salt-16b",
    name="department",
    value=Json::string("security"),
  )
  let payload : Map[String, Json] = {
    "iss": Json::string("https://multi.example"),
    "sub": Json::string("u-multi"),
    "_sd_alg": Json::string("sha-256"),
    "_sd": Json::array([Json::string(d.digest(@sdjwt.Sha256))]),
    "cnf": Json::object({ "jwk": hold_priv.to_public().to_json() }),
  }
  let jws1 = @jws.parse_compact_jws(
    @jws.sign_compact_jws(payload, s1, typ="example+sd-jwt")[:],
  )
  let jws2 = @jws.parse_compact_jws(
    @jws.sign_compact_jws(payload, s2, typ="example+sd-jwt")[:],
  )
  let multi_json : @sdjwt.SdJwtJsonSerialization = {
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
    disclosures: [d],
    kb_jwt: None,
  }
  let multi_str = multi_json.to_general_jws_json().stringify()
  let jwks_str = "{\"keys\":[" +
    iss1_priv.to_public().to_json().stringify() +
    "," +
    iss2_priv.to_public().to_json().stringify() +
    "]}"

  let verify1 = run_cli_args(
    [
      "verify", multi_str, "--issuer-jwk", jwks_str, "--signature-index", "1", "--json",
    ][:],
  )
  assert_eq(verify1.exit_code, 0)
  assert_true(verify1.stdout.contains("\"issuer_alg\": \"EdDSA\""))
  assert_true(verify1.stdout.contains("\"department\": \"security\""))

  let audit1 = run_cli_args(
    ["audit", multi_str, "--signature-index", "1", "--strict", "--json"][:],
  )
  assert_eq(audit1.exit_code, 0)
  assert_true(audit1.stdout.contains("\"issuer_alg\": \"EdDSA\""))

  let inspect_txt = run_cli_args(
    ["inspect", multi_str, "--signature-index", "1"][:],
  )
  assert_eq(inspect_txt.exit_code, 0)
  assert_true(inspect_txt.stdout.contains("Disclosed paths: department"))

  let bad_idx = run_cli_args(
    ["inspect", multi_str, "--signature-index", "-1"][:],
  )
  assert_eq(bad_idx.exit_code, 2)
}

///|
test "CLI parses decimal Int64 boundaries without wrapping" {
  assert_eq(parse_int64_str("9223372036854775807"), Some(9223372036854775807L))
  assert_eq(
    parse_int64_str("-9223372036854775808"),
    Some(-9223372036854775808L),
  )
  assert_eq(parse_int64_str("010"), Some(10L))
  for
    value in [
      "", "-", "+1", "1_0", "0x10", "-0b10", "0o10", " 1", "9223372036854775808",
      "-9223372036854775809",
    ] {
    assert_eq(parse_int64_str(value), None)
  }
}

///|
test "CLI rejects out-of-range flags before processing a credential" {
  for
    (command, flag, value) in [
      ("inspect", "--signature-index", "18446744073709551616"),
      ("audit", "--signature-index", "2147483648"),
      ("issue", "--decoys", "4294967296"),
      ("verify", "--now", "9223372036854775808"),
      ("verify", "--kb-max-age", "-1"),
      ("present", "--iat", "-9223372036854775809"),
    ] {
    let result = run_cli_args([command, flag, value][:])
    assert_eq(result.exit_code, 2)
    assert_true(
      result.stderr.contains("Invalid") && result.stderr.contains(flag),
    )
  }
}

///|
test "CLI nested path checks distinguish presence from boolean true" {
  let key = @jws.PrivateJwk::parse(
    "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE\"}"[:],
  )
  let public_key = key.to_public().to_json().stringify()
  let claims : Map[String, Json] = {
    "age": Json::object({
      "18": Json::boolean(true),
      "65": Json::boolean(false),
      "text": Json::string("true"),
      "number": Json::number(1.0),
      "empty": Json::null(),
    }),
    "literal.name": Json::string("Alice"),
  }
  let issued = @sdjwt.issue_sd_jwt(
    claims,
    @sdjwt.ClaimFrame::new(),
    @jws.JwkSigner::new(key),
  )
  let pres = issued.to_presentation()
  for
    token in [
      issued.compact,
      pres.to_general_jws_json().stringify(),
      pres.to_flattened_jws_json().stringify(),
    ] {
    let ok = run_cli_args(
      [
        "verify", token, "--issuer-jwk", public_key, "--require-claim", "literal.name",
        "--require-path", "age.65", "--require-path", "age.empty", "--require-true",
        "age.18", "--json",
      ][:],
    )
    assert_eq(ok.exit_code, 0)
    for
      (flag, path, expected) in [
        ("--require-path", "age.missing", 1),
        ("--require-path", "literal.name", 1),
        ("--require-path", "age[*]", 2),
        ("--require-true", "age.65", 1),
        ("--require-true", "age.text", 1),
        ("--require-true", "age.number", 1),
        ("--require-true", "age.empty", 1),
      ] {
      let bad = run_cli_args(
        [
          "verify", token, "--issuer-jwk", public_key, "--require-true", "age.18",
          flag, path, "--json",
        ][:],
      )
      assert_eq(bad.exit_code, expected)
      assert_eq(bad.stdout, "")
      assert_true(bad.stderr.contains(path))
    }
  }
}

///|
test "CLI verifies tool membership and exact scope before printing claims" {
  let key = @jws.PrivateJwk::parse(
    "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE\"}"[:],
  )
  let public_key = key.to_public().to_json().stringify()
  let claims : Map[String, Json] = {
    "scope": Json::object({ "schema": Json::string("analytics_ro") }),
    "tools": Json::array([Json::string("db.query"), Json::string("fs.read")]),
  }
  let pres = @sdjwt.issue_sd_jwt(
    claims,
    @sdjwt.ClaimFrame::new(),
    @jws.JwkSigner::new(key),
  ).to_presentation()
  for
    token in [
      pres.to_compact(),
      pres.to_general_jws_json().stringify(),
      pres.to_flattened_jws_json().stringify(),
    ] {
    let ok = run_cli_args(
      [
        "verify", token, "--issuer-jwk", public_key, "--require-member", "tools",
        "fs.read", "--require-member", "tools", "db.query", "--require-string", "scope.schema",
        "analytics_ro", "--json",
      ][:],
    )
    assert_eq(ok.exit_code, 0)
    assert_true(ok.stdout.contains("\"valid\": true"))
    for
      (flag, path, value, code) in [
        ("--require-string", "scope.schema", "ANALYTICS_RO", 1),
        ("--require-member", "tools", "mail.send", 1),
        ("--require-member", "scope.schema", "analytics_ro", 1),
        ("--require-string", "missing", "unused", 1),
        ("--require-member", "tools[*]", "db.query", 2),
      ] {
      let denied = run_cli_args(
        [
          "verify", token, "--issuer-jwk", public_key, "--require-member", "tools",
          "fs.read", flag, path, value, "--json",
        ][:],
      )
      assert_eq(denied.exit_code, code)
      assert_eq(denied.stdout, "")
      assert_true(denied.stderr.contains(path))
      assert_false(denied.stderr.contains(value))
    }
  }
}

///|
test "CLI rejects missing claim check arguments" {
  for flag in ["--require-string", "--require-member"] {
    for
      args in [
        ["verify", flag],
        ["verify", flag, "tools"],
        ["verify", flag, "tools", "--json"],
      ] {
      let result = run_cli_args(args[:])
      assert_eq(result.exit_code, 2)
      assert_true(result.stderr.contains(flag))
    }
  }
}

///|
test "CLI key binding age requires a clock and a bound presentation" {
  let key = @jws.PrivateJwk::parse(
    "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE\"}"[:],
  )
  let holder = @jws.PrivateJwk::parse(
    "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"}"[:],
  )
  let public_key = key.to_public().to_json().stringify()
  let issued = @sdjwt.issue_sd_jwt(
    { "iss": Json::string("issuer") },
    @sdjwt.ClaimFrame::new(),
    @jws.JwkSigner::new(key),
    holder_jwk=holder.to_public(),
  )
  let wallet = @sdjwt.HolderCredential::receive(
    issued.compact[:],
    @jws.JwkVerifier::new(key.to_public()),
  )
  let bound = wallet.present([], key_binding={
    signer: @jws.JwkSigner::new(holder),
    aud: "rp",
    nonce: "test",
    iat: 1000L,
  })
  let no_clock = run_cli_args(
    ["verify", bound, "--issuer-jwk", public_key, "--kb-max-age", "30"][:],
  )
  assert_eq(no_clock.exit_code, 2)
  assert_true(no_clock.stderr.contains("--now"))
  let wrong_nonce = run_cli_args(
    [
      "verify", bound, "--issuer-jwk", public_key, "--nonce", "other-challenge",
      "--json",
    ][:],
  )
  assert_eq(wrong_nonce.exit_code, 1)
  assert_eq(wrong_nonce.stdout, "")
  assert_true(wrong_nonce.stderr.contains("'nonce' mismatch"))
  assert_false(wrong_nonce.stderr.contains("other-challenge"))
  assert_false(wrong_nonce.stderr.contains("test"))
  for
    (token, now, code) in [
      (issued.compact, "1030", 1),
      (bound, "1030", 0),
      (bound, "1031", 1),
    ] {
    let result = run_cli_args(
      [
        "verify", token, "--issuer-jwk", public_key, "--kb-max-age", "30", "--now",
        now, "--json",
      ][:],
    )
    assert_eq(result.exit_code, code)
    if code == 1 {
      assert_eq(result.stdout, "")
    } else {
      assert_true(result.stdout.contains("\"key_binding_verified\": true"))
    }
  }
}

///|
test "CLI binding options require a KB-JWT in every serialization" {
  let key = @jws.PrivateJwk::parse(
    "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE\"}"[:],
  )
  let public_key = key.to_public().to_json()
  let jwk = public_key.stringify()
  let jwks = Json::object({ "keys": Json::array([public_key]) }).stringify()
  let pres = @sdjwt.issue_sd_jwt(
    { "iss": Json::string("issuer") },
    @sdjwt.ClaimFrame::new(),
    @jws.JwkSigner::new(key),
  ).to_presentation()
  for
    token in [
      pres.to_compact(),
      pres.to_flattened_jws_json().stringify(),
      pres.to_general_jws_json().stringify(),
    ] {
    for
      (flag, expected) in [
        ("--aud", "shop"),
        ("--nonce", "challenge"),
        ("--holder-jwk", jwk),
        ("--holder-jwks", jwks),
      ] {
      let rejected = run_cli_args(
        ["verify", token, "--issuer-jwk", jwk, flag, expected, "--json"][:],
      )
      assert_eq(rejected.exit_code, 1)
      assert_eq(rejected.stdout, "")
      assert_true(rejected.stderr.contains("KeyBindingRequired"))
    }
  }
}

///|
test "CLI leeway only applies with a clock and does not force key binding" {
  let key = @jws.PrivateJwk::parse(
    "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE\"}"[:],
  )
  let jwk = key.to_public().to_json().stringify()
  let token = @sdjwt.issue_sd_jwt(
      { "exp": Json::number(100.0) },
      @sdjwt.ClaimFrame::new(),
      @jws.JwkSigner::new(key),
    ).compact
  for
    (leeway, code) in [
      ("0", 1),
      ("1", 1),
      ("2", 0),
      ("-1", 2),
      ("9223372036854775808", 2),
      ("2.5", 2),
    ] {
    let result = run_cli_args(
      [
        "verify", token, "--issuer-jwk", jwk, "--leeway", leeway, "--now", "101",
        "--json",
      ][:],
    )
    assert_eq(result.exit_code, code)
    if code != 0 {
      assert_eq(result.stdout, "")
    }
  }
  let no_clock = run_cli_args(
    ["verify", token, "--issuer-jwk", jwk, "--leeway", "2"][:],
  )
  assert_eq(no_clock.exit_code, 2)
  assert_true(no_clock.stderr.contains("--now"))
}

///|
test "CLI issue merges repeated disclosure paths and rejects partial matches" {
  let key = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE\"}"
  let claims = "{\"iss\":\"issuer\",\"email\":\"private@example.com\",\"roles\":[\"staff\",\"editor\"],\"optional\":null}"
  let issued = run_cli_args(
    [
      "issue", "--claims", claims, "--issuer-jwk", key, "--disclose", "email, optional",
      "--disclose", "roles[*],email",
    ][:],
  )
  assert_eq(issued.exit_code, 0)
  let credential = @sdjwt.HolderCredential::from_unverified(issued.stdout[:])
  assert_eq(credential.disclosed_paths().length(), 4)
  let minimal = credential.present([])
  let verifier = @jws.JwkVerifier::new(
    @jws.PrivateJwk::parse(key[:]).to_public(),
  )
  let verified = @sdjwt.verify_presentation(minimal[:], verifier)
  assert_false(verified.processed_payload.contains("email"))
  assert_false(verified.processed_payload.contains("optional"))
  assert_eq(verified.require_path("roles"), Json::array([]))
  for
    bad in [
      "emali", "roles[2]", "roles[*].name", "email,,optional", "email,", " ", "",
    ] {
    let failure = run_cli_args(
      [
        "issue", "--claims", claims, "--issuer-jwk", key, "--disclose", "email",
        "--disclose", bad, "--json",
      ][:],
    )
    assert_eq(failure.exit_code, 2)
    assert_eq(failure.stdout, "")
    assert_true(failure.stderr.contains("--disclose"))
    assert_false(failure.stderr.contains("private@example.com"))
  }
}
