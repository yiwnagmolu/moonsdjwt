///|
// Public test fixtures only. The fixed clock, challenge and seed make this
// example reproducible offline. Never use them for real identities.
fn issuer_key() -> @jws.PrivateJwk raise {
  @jws.PrivateJwk::parse(
    "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE\"}"[:],
  )
}

///|
let shop = "https://shop.example"

///|
let challenge = "age-check-demo"

///|
fn make_presentation(selection : String, preview_only~ : Bool) -> Json raise {
  let issuer = issuer_key()
  let holder = @jws.PrivateJwk::parse(
    "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"c2A1Rp7UPedqIG_yUZ358JSUlNuUnbiUpOZuVPvvPg4\"}"[:],
  )
  let personal : Map[String, Json] = {
    "age_over_18": Json::boolean(true),
    "name": Json::string("Erika Mustermann"),
    "birthdate": Json::string("1990-08-12"),
    "city": Json::string("Berlin"),
    "nationality": Json::string("DE"),
  }
  let claims = personal.copy()
  claims["iss"] = Json::string("https://issuer.example")
  let issued = @sdjwt.issue_sd_jwt(
    claims,
    @sdjwt.ClaimFrame::from_claims(claims, personal.keys().to_array(), decoys=2),
    @jws.JwkSigner::new(issuer),
    holder_jwk=holder.to_public(),
    typ="demo+sd-jwt",
    salt_source=@sdjwt.SaltSource::Seeded("playground-demo"),
  )
  let wallet = @sdjwt.HolderCredential::receive(
    issued.compact[:],
    @jws.JwkVerifier::new(issuer.to_public()),
  )
  let paths : Array[String] = []
  if !selection.is_empty() {
    for path in selection.split(",") {
      paths.push(path.to_owned())
    }
  }
  if preview_only {
    let view = wallet.preview(paths)
    return Json::object({
      "wallet": Json::object(personal),
      "payload": Json::object(view.processed_payload),
    })
  }
  let token = wallet.present(paths, key_binding={
    signer: @jws.JwkSigner::new(holder),
    aud: shop,
    nonce: challenge,
    iat: 1735000100L,
  })
  Json::object({
    "wallet": Json::object(personal),
    "token": Json::string(token),
  })
}

///|
fn check_presentation(token : String, replay : Bool) -> Json raise {
  let policy : @sdjwt.VerificationPolicy = {
    ..@sdjwt.VerificationPolicy::for_key_binding(
      aud=if replay { "https://other.example" } else { shop },
      nonce=challenge,
      now=1735000120L,
      max_age_seconds=300L,
    ),
    expected_typ: Some("demo+sd-jwt"),
  }
  let result = @sdjwt.verify_presentation(
    token[:],
    @jws.JwkVerifier::new(issuer_key().to_public()),
    policy~,
  )
  Json::object({
    "payload": Json::object(result.processed_payload),
    "bound": Json::boolean(result.key_binding_verified),
    "count": Json::number(result.disclosed_count.to_double()),
  })
}

///|
fn failure(err : Error) -> String {
  Json::object({ "error": Json::string(err.to_string()) }).stringify()
}

///|
#export_name("preview")
pub fn preview(selection : String) -> String {
  make_presentation(selection, preview_only=true).stringify() catch {
    err => failure(err)
  }
}

///|
#export_name("present")
pub fn present(selection : String) -> String {
  make_presentation(selection, preview_only=false).stringify() catch {
    err => failure(err)
  }
}

///|
#export_name("verify")
pub fn verify(token : String, replay : Bool) -> String {
  check_presentation(token, replay).stringify() catch {
    err => failure(err)
  }
}
