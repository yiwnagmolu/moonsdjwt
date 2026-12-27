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
priv struct DemoWallet {
  credential : @sdjwt.HolderCredential
  signer : @jws.JwkSigner
  verifier : @jws.JwkVerifier
  personal : Map[String, Json]
  mut pending : (String, @sdjwt.PreparedPresentation)?
}

///|
let session : Ref[DemoWallet?] = Ref(None)

///|
fn demo_wallet() -> DemoWallet raise {
  if session.val is Some(wallet) {
    return wallet
  }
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
  let verifier = @jws.JwkVerifier::new(issuer.to_public())
  let wallet : DemoWallet = {
    credential: @sdjwt.HolderCredential::receive(issued.compact[:], verifier),
    signer: @jws.JwkSigner::new(holder),
    verifier,
    personal,
    pending: None,
  }
  session.val = Some(wallet)
  wallet
}

///|
fn preview_selection(selection : String) -> Json raise {
  let wallet = demo_wallet()
  wallet.pending = None
  let paths : Array[String] = []
  if !selection.is_empty() {
    for path in selection.split(",") {
      paths.push(path.to_owned())
    }
  }
  let prepared = wallet.credential.prepare(paths)
  wallet.pending = Some((selection, prepared))
  Json::object({
    "wallet": Json::object(wallet.personal),
    "payload": Json::object(prepared.preview.processed_payload),
  })
}

///|
fn confirm_selection(selection : String) -> Json raise {
  let wallet = demo_wallet()
  let pending = wallet.pending
  wallet.pending = None
  guard pending is Some((previous, prepared)) && previous == selection else {
    fail("Selection changed or already used. Preview again before confirming.")
  }
  let token = prepared.present(key_binding={
    signer: wallet.signer,
    aud: shop,
    nonce: challenge,
    iat: 1735000100L,
  })
  Json::object({
    "wallet": Json::object(wallet.personal),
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
    demo_wallet().verifier,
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
  preview_selection(selection).stringify() catch {
    err => failure(err)
  }
}

///|
#export_name("present")
pub fn present(selection : String) -> String {
  confirm_selection(selection).stringify() catch {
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
