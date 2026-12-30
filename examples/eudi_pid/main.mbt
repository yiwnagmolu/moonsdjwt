///|
fn run_eudi_pid_demo() -> Unit raise {
  // 1. Issuer & Holder Wallet keys (EC P-256 / ES256, test-only demo keys)
  let issuer_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE\",\"kid\":\"pid-issuer-2026\"}"[:],
  )
  let holder_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"c2A1Rp7UPedqIG_yUZ358JSUlNuUnbiUpOZuVPvvPg4\",\"kid\":\"wallet-key-1\"}"[:],
  )
  let issuer_signer = @jws.JwkSigner::new(issuer_priv)
  let issuer_verifier = @jws.JwkVerifier::new(issuer_priv.to_public())
  let holder_signer = @jws.JwkSigner::new(holder_priv)

  // 2. EUDI Person Identification Data (PID) claims
  let pid_claims : Map[String, Json] = {
    "iss": Json::string("https://pid-issuer.example.eu"),
    "vct": Json::string("urn:eudi:pid:1"),
    "iat": Json::number(1735000000.0),
    "exp": Json::number(1893456000.0),
    "given_name": Json::string("Erika"),
    "family_name": Json::string("Mustermann"),
    "birthdate": Json::string("1990-08-12"),
    "address": Json::object({
      "street_address": Json::string("Heidestrasse 17"),
      "locality": Json::string("Berlin"),
      "country": Json::string("DE"),
    }),
    "age_equal_or_over": Json::object({
      "18": Json::boolean(true),
      "21": Json::boolean(true),
      "65": Json::boolean(false),
    }),
    "nationalities": Json::array([Json::string("DE"), Json::string("FR")]),
  }

  // Recursive selective disclosure (`age_equal_or_over` and its sub-claims),
  // nested structured `address`, array elements `nationalities`, + 2 decoy digests.
  let frame = @sdjwt.ClaimFrame::from_claims(
    pid_claims,
    [
      "given_name", "family_name", "birthdate", "address.street_address", "address.locality",
      "address.country", "age_equal_or_over", "age_equal_or_over.18", "age_equal_or_over.21",
      "age_equal_or_over.65", "nationalities[0]", "nationalities[1]",
    ],
    decoys=2,
  )

  let issued = @sdjwt.issue_sd_jwt(
    pid_claims,
    frame,
    issuer_signer,
    hash_alg=@sdjwt.HashAlg::Sha256,
    holder_jwk=holder_priv.to_public(),
    typ="dc+sd-jwt",
    salt_source=@sdjwt.SaltSource::Seeded("eudi-pid-demo-v1"),
  )

  // 3. Holder Wallet receives & verifies Issuer signature, then presents minimal claims
  let wallet_cred = @sdjwt.HolderCredential::receive(
    issued.compact[:],
    issuer_verifier,
  )
  let selected = ["age_equal_or_over.18", "nationalities[0]"]
  let prepared = wallet_cred.prepare(selected)
  let preview = prepared.preview
  println(
    "Preview automatic parents: " +
    Json::array(preview.automatic_paths.map(Json::string)).stringify(),
  )
  let presentation = prepared.present(key_binding={
    signer: holder_signer,
    aud: "https://shop.example.eu",
    nonce: "age-check-2026",
    iat: 1735000100L,
  })

  // 4. Online Merchant Verifier checks signature, KB-JWT, audience, nonce, typ, and claims
  let policy : @sdjwt.VerificationPolicy = {
    ..@sdjwt.VerificationPolicy::for_key_binding(
      aud="https://shop.example.eu",
      nonce="age-check-2026",
      now=1735000120L,
      max_age_seconds=300L,
      leeway_seconds=2L,
    ),
    expected_typ: Some("dc+sd-jwt"),
    required_claims: ["vct", "age_equal_or_over"],
  }
  let verified = @sdjwt.verify_presentation(
    presentation[:],
    issuer_verifier,
    policy~,
  )
  guard verified.require_path("age_equal_or_over.18") is True else {
    fail("the merchant requires an affirmative 18+ claim")
  }
  let audit = @sdjwt.audit_token(presentation[:])

  // Confirm undisclosed PII is never revealed in processed payload
  let payload = verified.processed_payload
  if Json::object(preview.processed_payload) != Json::object(payload) {
    fail("wallet preview differs from verified payload")
  }
  if payload.contains("given_name") ||
    payload.contains("family_name") ||
    payload.contains("birthdate") {
    fail("undisclosed PII leaked into verified payload")
  }
  // Concealing every child leaves the public address container empty.
  guard verified.require_path("address") is Object(address) &&
    address.is_empty() else {
    fail("unexpected address details")
  }
  if verified.require_path("nationalities") != Json::array([Json::string("DE")]) ||
    verified.require_path("age_equal_or_over") !=
    Json::object({ "18": Json::boolean(true) }) {
    fail("expected only the selected nationality and age threshold")
  }
  if audit.has_errors() {
    fail("unexpected RFC 9901 security audit errors")
  }

  println("=== EUDI PID Minimal Disclosure Demo (dc+sd-jwt / ES256) ===")
  println(
    "Issued disclosures: " +
    issued.disclosures.length().to_string() +
    " | Presented disclosures: " +
    verified.disclosed_count.to_string() +
    " (of " +
    verified.total_embedded_digests.to_string() +
    " total digests incl. parent + decoys)",
  )
  println("Key Binding verified: " + verified.key_binding_verified.to_string())
  println("Audit findings: " + audit.findings.length().to_string())
  println("Verified claims seen by Relying Party:")
  println(Json::object(payload).stringify(indent=2))
}

///|
fn main {
  run_eudi_pid_demo() catch {
    err => {
      eprintln("EUDI PID demo failed: " + err.to_string())
      @env.exit(1)
    }
  }
}
