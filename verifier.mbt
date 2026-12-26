///|
/// Verification policy controlling RFC 9901 SD-JWT and Key Binding checks.
pub(all) struct VerificationPolicy {
  require_key_binding : Bool
  verify_optional_kb : Bool
  expected_aud : String?
  expected_nonce : String?
  expected_typ : String?
  allowed_algs : Array[String]?
  allowed_hash_algs : Array[HashAlg]?
  now : Int64?
  leeway_seconds : Int64
  kb_max_age_seconds : Int64?
  required_claims : Array[String]
  max_depth : Int32
}

///|
/// Create a default `VerificationPolicy` with `require_key_binding = false`,
/// `verify_optional_kb = true`, `leeway_seconds = 0`, and `max_depth = 32`.
pub fn VerificationPolicy::default() -> VerificationPolicy {
  {
    require_key_binding: false,
    verify_optional_kb: true,
    expected_aud: None,
    expected_nonce: None,
    expected_typ: None,
    allowed_algs: None,
    allowed_hash_algs: None,
    now: None,
    leeway_seconds: 0L,
    kb_max_age_seconds: None,
    required_claims: [],
    max_depth: 32,
  }
}

///|
/// Require a KB-JWT bound to a verifier challenge, with an explicit clock and
/// maximum age. All times are in seconds. The verifier checks the policy
/// before using any time offsets.
pub fn VerificationPolicy::for_key_binding(
  aud~ : String,
  nonce~ : String,
  now~ : Int64,
  max_age_seconds~ : Int64,
  leeway_seconds~ : Int64 = 0L,
) -> VerificationPolicy {
  {
    ..VerificationPolicy::default(),
    require_key_binding: true,
    expected_aud: Some(aud),
    expected_nonce: Some(nonce),
    now: Some(now),
    kb_max_age_seconds: Some(max_age_seconds),
    leeway_seconds,
  }
}

///|
/// Result returned after successful RFC 9901 §7.1 / §7.3 verification.
pub struct VerifiedPresentation {
  issuer_header : Map[String, Json]
  issuer_alg : String
  issuer_typ : String?
  sd_alg : HashAlg
  processed_payload : Map[String, Json]
  disclosed_count : Int32
  total_embedded_digests : Int32
  decoy_or_undisclosed_count : Int32
  kb_header : Map[String, Json]?
  kb_payload : Map[String, Json]?
  key_binding_verified : Bool
  holder_jwk : @jws.PublicJwk?
}

///|
/// Read an exact path in the verified payload. Array indices refer to the
/// reconstructed array, after undisclosed elements have been omitted.
/// A present JSON null is returned as-is. Missing claims raise MissingRequiredClaim.
pub fn VerifiedPresentation::require_path(
  self : VerifiedPresentation,
  path : String,
) -> Json raise SdJwtError {
  let segments = parse_claim_path(path[:])
  // Validate the entire path before walking the payload, even if a parent is absent.
  for segment in segments {
    match segment {
      Prop(key) | ArrIdx(key, _) if !key.contains("*") && !key.contains("]") =>
        ()
      _ => raise InvalidClaimPath("expected an exact claim path: " + path)
    }
  }
  let mut current = Json::object(self.processed_payload)
  for segment in segments {
    guard current is Object(obj) else { raise MissingRequiredClaim(path) }
    match segment {
      Prop(key) => {
        guard obj.get(key) is Some(value) else {
          raise MissingRequiredClaim(path)
        }
        current = value
      }
      ArrIdx(key, idx) => {
        guard obj.get(key) is Some(Array(items)) && idx < items.length() else {
          raise MissingRequiredClaim(path)
        }
        current = items[idx]
      }
      ArrAll(_) => raise InvalidClaimPath(path)
    }
  }
  current
}

///|
/// Conditions on a single verified claim. ContainsString matches a direct
/// string element of an array, never a substring or a nested element.
pub(all) enum ClaimCheck {
  Present
  IsTrue
  StringEquals(String)
  ContainsString(String)
}

///|
/// Check a verified claim with exact, case-sensitive comparison and no type
/// coercion. Missing or malformed paths raise the same errors as require_path.
/// A present value of the wrong type returns false. Present accepts JSON null.
pub fn VerifiedPresentation::check_claim(
  self : VerifiedPresentation,
  path : String,
  check : ClaimCheck,
) -> Bool raise SdJwtError {
  let value = self.require_path(path)
  match check {
    Present => true
    IsTrue => value is True
    StringEquals(expected) => value is String(actual) && actual == expected
    ContainsString(expected) => {
      guard value is Array(items) else { return false }
      items.any(fn(item) { item is String(actual) && actual == expected })
    }
  }
}

///|
priv struct ReconstructState {
  disc_map : Map[String, Disclosure]
  seen_digests : Map[String, Bool]
  used_digests : Map[String, Bool]
  max_depth : Int32
}

///|
fn reconstruct_json(
  state : ReconstructState,
  value : Json,
  depth : Int32,
) -> Json raise SdJwtError {
  if depth > state.max_depth {
    raise MaxDepthExceeded(depth)
  }
  match value {
    Object(obj) => Json::object(reconstruct_object(state, obj, depth))
    Array(arr) => Json::array(reconstruct_array(state, arr, depth))
    _ => value
  }
}

///|
fn reconstruct_object(
  state : ReconstructState,
  obj : Map[String, Json],
  depth : Int32,
) -> Map[String, Json] raise SdJwtError {
  if depth > state.max_depth {
    raise MaxDepthExceeded(depth)
  }
  if depth > 0 && obj.contains("_sd_alg") {
    raise NestedSdAlg
  }
  if obj.contains("...") {
    raise ReservedClaimName("...")
  }
  let out : Map[String, Json] = Map([])
  for k, v in obj {
    if k == "_sd" || (depth == 0 && k == "_sd_alg") {
      continue
    }
    out[k] = reconstruct_json(state, v, depth + 1)
  }
  match obj.get("_sd") {
    None => ()
    Some(Array(digest_items)) =>
      for item in digest_items {
        let digest = match item {
          String(d) => d
          _ =>
            raise InvalidSdArray("every item in '_sd' array must be a string")
        }
        if state.seen_digests.contains(digest) {
          raise DuplicateDigest(digest)
        }
        state.seen_digests[digest] = true
        match state.disc_map.get(digest) {
          None => ()
          Some(disc) => {
            let name = match disc.claim_name {
              Some(n) => n
              None =>
                raise InvalidDisclosureFormat(
                  "2-element array disclosure cannot satisfy object property '_sd' digest",
                )
            }
            if name == "_sd" || name == "..." {
              raise ReservedClaimName(name)
            }
            if name == "_sd_alg" {
              raise NestedSdAlg
            }
            if out.contains(name) {
              raise DuplicateClaimName(name)
            }
            state.used_digests[digest] = true
            out[name] = reconstruct_json(state, disc.claim_value, depth + 1)
          }
        }
      }
    Some(_) =>
      raise InvalidSdArray("'_sd' claim must be an array of digest strings")
  }
  out
}

///|
fn reconstruct_array(
  state : ReconstructState,
  arr : Array[Json],
  depth : Int32,
) -> Array[Json] raise SdJwtError {
  if depth > state.max_depth {
    raise MaxDepthExceeded(depth)
  }
  let out : Array[Json] = []
  for elem in arr {
    match elem {
      Object(m) if m.contains("...") => {
        if m.length() != 1 {
          raise InvalidDotsObject(
            "array digest object with '...' must not have any other keys",
          )
        }
        let digest = match m.get("...") {
          Some(String(d)) => d
          _ => raise InvalidDotsObject("value of '...' must be a digest string")
        }
        if state.seen_digests.contains(digest) {
          raise DuplicateDigest(digest)
        }
        state.seen_digests[digest] = true
        match state.disc_map.get(digest) {
          None => ()
          Some(disc) => {
            match disc.claim_name {
              Some(_) =>
                raise InvalidDisclosureFormat(
                  "3-element property disclosure cannot satisfy array '...' digest",
                )
              None => ()
            }
            state.used_digests[digest] = true
            out.push(reconstruct_json(state, disc.claim_value, depth + 1))
          }
        }
      }
      _ => out.push(reconstruct_json(state, elem, depth + 1))
    }
  }
  out
}

///|
fn parse_numeric_epoch(
  val : Json,
  claim : String,
  as_kb~ : Bool,
) -> Int64 raise SdJwtError {
  match val {
    Number(n, ..) => {
      if !n.is_finite() ||
        n < -9223372036854775808.0 ||
        n >= 9223372036854775808.0 {
        if as_kb {
          raise InvalidKbClaim(
            "KB-JWT '" + claim + "' outside supported time range",
          )
        } else {
          raise InvalidJson("JWT '" + claim + "' outside supported time range")
        }
      }
      n.to_int64()
    }
    _ =>
      if as_kb {
        raise InvalidKbClaim("KB-JWT '" + claim + "' must be a number")
      } else {
        raise InvalidJson("JWT '" + claim + "' must be a number")
      }
  }
}

///|
// A nonnegative distance between two signed timestamps can span all 64
// bits. Compare it to the allowance without adding to a signed timestamp.
fn compare_elapsed(end : Int64, start : Int64, allowance : UInt64) -> Int32 {
  if end < start {
    return -1
  }
  (end.reinterpret_as_uint64() - start.reinterpret_as_uint64()).compare(
    allowance,
  )
}

///|
fn check_temporal_claims(
  payload : Map[String, Json],
  policy : VerificationPolicy,
) -> Unit raise SdJwtError {
  match policy.now {
    None => ()
    Some(now) => {
      let leeway = policy.leeway_seconds.reinterpret_as_uint64()
      match payload.get("exp") {
        Some(v) => {
          let exp = parse_numeric_epoch(v, "exp", as_kb=false)
          if compare_elapsed(now, exp, leeway) >= 0 {
            raise TokenExpired(
              "token expired at " +
              exp.to_string() +
              " (now=" +
              now.to_string() +
              ")",
            )
          }
        }
        None => ()
      }
      match payload.get("nbf") {
        Some(v) => {
          let nbf = parse_numeric_epoch(v, "nbf", as_kb=false)
          if compare_elapsed(nbf, now, leeway) > 0 {
            raise TokenNotYetValid(
              "token not valid before " +
              nbf.to_string() +
              " (now=" +
              now.to_string() +
              ")",
            )
          }
        }
        None => ()
      }
    }
  }
}

///|
fn verify_parsed_sd_jwt_presentation(
  pres : SdJwtPresentation,
  parsed_issuer_jws : @jws.CompactJws,
  issuer_verifier : &@jws.Verifier,
  policy~ : VerificationPolicy = VerificationPolicy::default(),
  holder_verifier? : &@jws.Verifier,
) -> VerifiedPresentation raise SdJwtError {
  // RFC 9901 §7.3 Steps 1-2 & §9.5: policy decision happens before looking at
  // whether a KB-JWT was supplied.
  if policy.leeway_seconds < 0L {
    raise InvalidVerificationPolicy("leeway_seconds must be non-negative")
  }
  if policy.leeway_seconds > 0L && policy.now is None {
    raise InvalidVerificationPolicy("leeway_seconds requires now")
  }
  if policy.kb_max_age_seconds is Some(age) {
    if age < 0L {
      raise InvalidVerificationPolicy("kb_max_age_seconds must be non-negative")
    }
    if policy.now is None {
      raise InvalidVerificationPolicy("kb_max_age_seconds requires now")
    }
  }
  if policy.require_key_binding && pres.kb_jwt is None {
    raise KeyBindingRequired
  }
  let issuer_jws = @jws.verify_parsed_jws(
    parsed_issuer_jws,
    issuer_verifier,
    allowed_algs?=policy.allowed_algs,
    expected_typ?=policy.expected_typ,
  ) catch {
    err => raise map_jws_error(err)
  }
  let sd_alg = match issuer_jws.payload.get("_sd_alg") {
    None => HashAlg::Sha256
    Some(String(name)) => HashAlg::from_name(name)
    Some(_) => raise UnsupportedHashAlg("_sd_alg claim must be a string")
  }
  match policy.allowed_hash_algs {
    Some(allowed) =>
      if !allowed.contains(sd_alg) {
        raise UnsupportedHashAlg(
          "hash algorithm '" + sd_alg.name() + "' disallowed by policy",
        )
      }
    None => ()
  }
  let disc_map : Map[String, Disclosure] = Map([])
  let digests : Array[String] = []
  for d in pres.disclosures {
    let dig = d.digest(sd_alg)
    if disc_map.contains(dig) {
      raise DuplicateDigest(dig)
    }
    disc_map[dig] = d
    digests.push(dig)
  }
  let state : ReconstructState = {
    disc_map,
    seen_digests: Map([]),
    used_digests: Map([]),
    max_depth: policy.max_depth,
  }
  let processed_payload = reconstruct_object(state, issuer_jws.payload, 0)
  // RFC 9901 §7.1 Step 5: every provided disclosure must be referenced.
  if state.used_digests.length() != pres.disclosures.length() {
    for dig in digests {
      if !state.used_digests.contains(dig) {
        raise UnreferencedDisclosure(dig)
      }
    }
  }
  // RFC 9901 §7.1 Step 6 & §9.7: check validity claims on Processed Payload.
  check_temporal_claims(processed_payload, policy)
  for req in policy.required_claims {
    if !processed_payload.contains(req) {
      raise MissingRequiredClaim(req)
    }
  }
  let holder_jwk = @jws.extract_cnf_jwk(processed_payload) catch {
    err => raise map_jws_error(err)
  }
  let total_embedded = state.seen_digests.length()
  let disclosed_count = state.used_digests.length()
  let decoy_or_undisclosed_count = total_embedded - disclosed_count
  let should_verify_kb = policy.require_key_binding ||
    (pres.kb_jwt is Some(_) && policy.verify_optional_kb)
  if should_verify_kb {
    let kb_str = match pres.kb_jwt {
      Some(s) => s
      None => raise KeyBindingRequired
    }
    let kb_parsed = @jws.parse_compact_jws(kb_str[:]) catch {
      err => raise map_jws_error(err)
    }
    match kb_parsed.typ {
      Some("kb+jwt") => ()
      Some(other) => raise InvalidKbHeaderTyp(other)
      None => raise InvalidKbHeaderTyp("<missing>")
    }
    let hv : &@jws.Verifier = match holder_verifier {
      Some(custom) => custom
      None =>
        match holder_jwk {
          Some(pub_jwk) => @jws.JwkVerifier::new(pub_jwk)
          None => raise MissingHolderKey
        }
    }
    let verified_kb = @jws.verify_parsed_jws(
      kb_parsed,
      hv,
      allowed_algs?=policy.allowed_algs,
      expected_typ="kb+jwt",
    ) catch {
      err => raise map_jws_error(err)
    }
    // Validate required KB-JWT payload claims per §4.3 & §7.3 Step 5e-g
    let iat = match verified_kb.payload.get("iat") {
      Some(v) => parse_numeric_epoch(v, "iat", as_kb=true)
      None => raise InvalidKbClaim("KB-JWT missing required 'iat' claim")
    }
    match policy.now {
      Some(now) => {
        let leeway = policy.leeway_seconds.reinterpret_as_uint64()
        if compare_elapsed(iat, now, leeway) > 0 {
          raise InvalidKbClaim("KB-JWT 'iat' is in the future")
        }
        match policy.kb_max_age_seconds {
          Some(max_age) =>
            if compare_elapsed(
                now,
                iat,
                max_age.reinterpret_as_uint64() + leeway,
              ) >
              0 {
              raise TokenExpired("KB-JWT exceeded kb_max_age_seconds")
            }
          None => ()
        }
      }
      None => ()
    }
    let aud = match verified_kb.payload.get("aud") {
      Some(String(s)) => s
      Some(_) => raise InvalidKbClaim("KB-JWT 'aud' MUST be a single string")
      None => raise InvalidKbClaim("KB-JWT missing required 'aud' claim")
    }
    match policy.expected_aud {
      Some(expected) =>
        if aud != expected {
          raise InvalidKbClaim(
            "KB-JWT 'aud' mismatch: expected '" +
            expected +
            "', got '" +
            aud +
            "'",
          )
        }
      None => ()
    }
    let nonce = match verified_kb.payload.get("nonce") {
      Some(String(s)) => s
      Some(_) => raise InvalidKbClaim("KB-JWT 'nonce' MUST be a string")
      None => raise InvalidKbClaim("KB-JWT missing required 'nonce' claim")
    }
    match policy.expected_nonce {
      Some(expected) =>
        if nonce != expected {
          raise InvalidKbClaim("KB-JWT 'nonce' mismatch")
        }
      None => ()
    }
    let got_sd_hash = match verified_kb.payload.get("sd_hash") {
      Some(String(s)) => s
      Some(_) => raise InvalidKbClaim("KB-JWT 'sd_hash' MUST be a string")
      None => raise InvalidKbClaim("KB-JWT missing required 'sd_hash' claim")
    }
    let expected_sd_hash = compute_presentation_sd_hash(
      sd_alg,
      pres.issuer_jwt,
      pres.disclosures,
    )
    if !@crypto.ct_eq(
        @utf8.encode(got_sd_hash[:])[:],
        @utf8.encode(expected_sd_hash[:])[:],
      ) {
      raise SdHashMismatch
    }
    {
      issuer_header: issuer_jws.header,
      issuer_alg: issuer_jws.alg,
      issuer_typ: issuer_jws.typ,
      sd_alg,
      processed_payload,
      disclosed_count,
      total_embedded_digests: total_embedded,
      decoy_or_undisclosed_count,
      kb_header: Some(verified_kb.header),
      kb_payload: Some(verified_kb.payload),
      key_binding_verified: true,
      holder_jwk,
    }
  } else {
    {
      issuer_header: issuer_jws.header,
      issuer_alg: issuer_jws.alg,
      issuer_typ: issuer_jws.typ,
      sd_alg,
      processed_payload,
      disclosed_count,
      total_embedded_digests: total_embedded,
      decoy_or_undisclosed_count,
      kb_header: None,
      kb_payload: None,
      key_binding_verified: false,
      holder_jwk,
    }
  }
}

///|
/// Verify an already parsed `SdJwtPresentation` per IETF RFC 9901 §7.1 & §7.3.
pub fn verify_sd_jwt_presentation(
  pres : SdJwtPresentation,
  issuer_verifier : &@jws.Verifier,
  policy~ : VerificationPolicy = VerificationPolicy::default(),
  holder_verifier? : &@jws.Verifier,
) -> VerifiedPresentation raise SdJwtError {
  if policy.require_key_binding && pres.kb_jwt is None {
    raise KeyBindingRequired
  }
  let parsed_issuer_jws = @jws.parse_compact_jws(pres.issuer_jwt[:]) catch {
    err => raise map_jws_error(err)
  }
  verify_parsed_sd_jwt_presentation(
    pres,
    parsed_issuer_jws,
    issuer_verifier,
    policy~,
    holder_verifier?,
  )
}

///|
/// Parse and verify a Compact Serialization SD-JWT or SD-JWT+KB string.
pub fn verify_presentation(
  compact : StringView,
  issuer_verifier : &@jws.Verifier,
  policy~ : VerificationPolicy = VerificationPolicy::default(),
  holder_verifier? : &@jws.Verifier,
) -> VerifiedPresentation raise SdJwtError {
  let pres = parse_compact_presentation(compact)
  verify_sd_jwt_presentation(pres, issuer_verifier, policy~, holder_verifier?)
}

///|
/// Parse and verify an RFC 9901 Section 8 JWS JSON Serialization SD-JWT or
/// SD-JWT+KB.
pub fn verify_jws_json_presentation(
  json_text : StringView,
  issuer_verifier : &@jws.Verifier,
  signature_index~ : Int32 = 0,
  policy~ : VerificationPolicy = VerificationPolicy::default(),
  holder_verifier? : &@jws.Verifier,
) -> VerifiedPresentation raise SdJwtError {
  let parsed = parse_jws_json_serialization(json_text)
  let pres = parsed.to_presentation(signature_index~)
  verify_sd_jwt_presentation(pres, issuer_verifier, policy~, holder_verifier?)
}

///|
/// Automatically detect Compact vs RFC 9901 Section 8 JWS JSON Serialization
/// and verify the presentation (selecting `signature_index` for General JWS
/// JSON multi-signature envelopes).
pub fn verify_auto_presentation(
  input : StringView,
  issuer_verifier : &@jws.Verifier,
  signature_index~ : Int32 = 0,
  policy~ : VerificationPolicy = VerificationPolicy::default(),
  holder_verifier? : &@jws.Verifier,
) -> VerifiedPresentation raise SdJwtError {
  let trimmed = input.trim()
  if trimmed.has_prefix("{") {
    verify_jws_json_presentation(
      trimmed,
      issuer_verifier,
      signature_index~,
      policy~,
      holder_verifier?,
    )
  } else if signature_index != 0 {
    raise InvalidJwsJsonSerialization(
      "signature_index != 0 requires JWS JSON serialization",
    )
  } else {
    verify_presentation(trimmed, issuer_verifier, policy~, holder_verifier?)
  }
}
