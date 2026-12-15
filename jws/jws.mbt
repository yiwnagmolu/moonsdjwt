///|
/// Open trait for pluggable JWS signers (e.g., built-in `JwkSigner` or custom
/// external crypto backends).
pub(open) trait Signer {
  fn alg(Self) -> String
  fn kid(Self) -> String?
  fn sign(Self, BytesView) -> Bytes raise JwsError
}

///|
/// Open trait for pluggable JWS verifiers.
pub(open) trait Verifier {
  fn verify(
    Self,
    alg~ : String,
    kid~ : String?,
    signing_input~ : BytesView,
    signature~ : BytesView,
  ) -> Bool
}

///|
/// Built-in JWS signer backed by a `PrivateJwk` (`ES256`, `EdDSA`, `HS256`,
/// `HS384`, `HS512`).
pub struct JwkSigner {
  key : PrivateJwk
  alg_name : String
  key_id : String?
}

///|
/// Create a `JwkSigner`. If `alg` is omitted, infers `ES256` for EC P-256,
/// `EdDSA` for OKP Ed25519, and `HS256` for `oct`.
pub fn JwkSigner::new(
  key : PrivateJwk,
  alg? : String,
) -> JwkSigner raise JwsError {
  let chosen = match alg {
    Some(a) => a
    None =>
      match key {
        EcP256(..) => "ES256"
        OkpEd25519(..) => "EdDSA"
        Oct(..) => "HS256"
      }
  }
  if chosen.to_lower() == "none" {
    raise AlgorithmNoneForbidden
  }
  match (key, chosen) {
    (EcP256(..), "ES256") => ()
    (OkpEd25519(..), "EdDSA") => ()
    (Oct(..), "HS256" | "HS384" | "HS512") => ()
    _ =>
      raise KeyTypeMismatch("JWK type incompatible with alg '" + chosen + "'")
  }
  let kid = match key {
    EcP256(kid~, ..) | OkpEd25519(kid~, ..) | Oct(kid~, ..) => kid
  }
  { key, alg_name: chosen, key_id: kid, }
}

///|
pub impl Signer for JwkSigner with fn alg(self) {
  self.alg_name
}

///|
pub impl Signer for JwkSigner with fn kid(self) {
  self.key_id
}

///|
pub impl Signer for JwkSigner with fn sign(self, signing_input) {
  match (self.key, self.alg_name) {
    (EcP256(d~, ..), "ES256") =>
      @crypto.es256_sign(d[:], signing_input) catch {
        err => raise SignatureInvalid(err.to_string())
      }
    (OkpEd25519(x~, d~, ..), "EdDSA") =>
      @crypto.ed25519_sign_with_public(d[:], x[:], signing_input) catch {
        err => raise SignatureInvalid(err.to_string())
      }
    (Oct(k~, ..), "HS256") => @crypto.hmac_sha256(key=k[:], data=signing_input)
    (Oct(k~, ..), "HS384") => @crypto.hmac_sha384(key=k[:], data=signing_input)
    (Oct(k~, ..), "HS512") => @crypto.hmac_sha512(key=k[:], data=signing_input)
    _ => raise UnsupportedAlg(self.alg_name)
  }
}

///|
pub extend JwkSigner with Signer::{alg, kid, sign}

///|
/// Built-in JWS verifier backed by a single `PublicJwk`, strictly enforcing key
/// type to algorithm compatibility.
pub struct JwkVerifier {
  key : PublicJwk
  expected_alg : String?
}

///|
pub fn JwkVerifier::new(key : PublicJwk, expected_alg? : String) -> JwkVerifier {
  { key, expected_alg, }
}

///|
fn verify_with_public_jwk(
  key : PublicJwk,
  alg : String,
  signing_input : BytesView,
  signature : BytesView,
) -> Bool {
  if alg.to_lower() == "none" {
    return false
  }
  match (key, alg) {
    (EcP256(x~, y~, ..), "ES256") =>
      @crypto.es256_verify(x[:], y[:], signing_input, signature)
    (OkpEd25519(x~, ..), "EdDSA") =>
      @crypto.ed25519_verify(x[:], signing_input, signature)
    (Oct(k~, ..), "HS256") =>
      @crypto.ct_eq(
        @crypto.hmac_sha256(key=k[:], data=signing_input)[:],
        signature,
      )
    (Oct(k~, ..), "HS384") =>
      @crypto.ct_eq(
        @crypto.hmac_sha384(key=k[:], data=signing_input)[:],
        signature,
      )
    (Oct(k~, ..), "HS512") =>
      @crypto.ct_eq(
        @crypto.hmac_sha512(key=k[:], data=signing_input)[:],
        signature,
      )
    _ => false
  }
}

///|
pub impl Verifier for JwkVerifier with fn verify(
  self,
  alg~,
  kid~,
  signing_input~,
  signature~,
) {
  ignore(kid)
  match self.expected_alg {
    Some(exp) => if alg != exp { return false }
    None => ()
  }
  verify_with_public_jwk(self.key, alg, signing_input, signature)
}

///|
pub extend JwkVerifier with Verifier::{verify}

///|
/// Verifier backed by a JSON Web Key Set (`{ "keys": [...] }`).
pub struct JwksVerifier {
  keys : Array[PublicJwk]
}

///|
pub fn JwksVerifier::new(keys : Array[PublicJwk]) -> JwksVerifier {
  { keys, }
}

///|
pub fn JwksVerifier::from_json(json : Json) -> JwksVerifier raise JwsError {
  let obj = match json {
    Object(m) => m
    _ => raise InvalidJwk("JWKS must be a JSON object")
  }
  let arr = match obj.get("keys") {
    Some(Array(a)) => a
    _ => raise InvalidJwk("JWKS must contain a 'keys' array")
  }
  let keys : Array[PublicJwk] = []
  for item in arr {
    keys.push(PublicJwk::from_json(item))
  }
  { keys, }
}

///|
pub impl Verifier for JwksVerifier with fn verify(
  self,
  alg~,
  kid~,
  signing_input~,
  signature~,
) {
  if alg.to_lower() == "none" {
    return false
  }
  for key in self.keys {
    let kid_matches = match (kid, key.kid()) {
      (Some(wanted), Some(k)) => wanted == k
      (Some(_), None) => false
      (None, _) => true
    }
    if kid_matches && verify_with_public_jwk(key, alg, signing_input, signature) {
      return true
    }
  }
  false
}

///|
pub extend JwksVerifier with Verifier::{verify}

///|
/// Closure-backed signer for integrating external JWS providers.
pub struct FnSigner {
  alg_name : String
  key_id : String?
  sign_fn : (BytesView) -> Bytes raise JwsError
}

///|
pub fn FnSigner::new(
  alg : String,
  sign_fn : (BytesView) -> Bytes raise JwsError,
  kid? : String,
) -> FnSigner raise JwsError {
  if alg.to_lower() == "none" {
    raise AlgorithmNoneForbidden
  }
  { alg_name: alg, key_id: kid, sign_fn, }
}

///|
pub impl Signer for FnSigner with fn alg(self) {
  self.alg_name
}

///|
pub impl Signer for FnSigner with fn kid(self) {
  self.key_id
}

///|
pub impl Signer for FnSigner with fn sign(self, signing_input) {
  (self.sign_fn)(signing_input)
}

///|
pub extend FnSigner with Signer::{alg, kid, sign}

///|
/// Closure-backed verifier for integrating external JWS providers.
pub struct FnVerifier {
  verify_fn : (String, String?, BytesView, BytesView) -> Bool
}

///|
pub fn FnVerifier::new(
  verify_fn : (String, String?, BytesView, BytesView) -> Bool,
) -> FnVerifier {
  { verify_fn, }
}

///|
pub impl Verifier for FnVerifier with fn verify(
  self,
  alg~,
  kid~,
  signing_input~,
  signature~,
) {
  if alg.to_lower() == "none" {
    return false
  }
  (self.verify_fn)(alg, kid, signing_input, signature)
}

///|
pub extend FnVerifier with Verifier::{verify}

///|
/// Parsed JWS Compact Serialization preserving exact encoded wire segments
/// so signature verification always runs over the original protected.payload
/// ASCII bytes.
pub struct CompactJws {
  raw_protected : String
  raw_payload : String
  raw_signature : String
  header : Map[String, Json]
  payload : Map[String, Json]
  alg : String
  typ : String?
  kid : String?
  signature : Bytes
}

///|
fn ascii_jws_signing_input(
  raw_protected : String,
  raw_payload : String,
) -> Bytes {
  let plen = raw_protected.length()
  let qlen = raw_payload.length()
  let out = FixedArray::make(plen + 1 + qlen, b'.')
  for i in 0..<plen {
    out[i] = raw_protected[i].to_byte()
  }
  for i in 0..<qlen {
    out[plen + 1 + i] = raw_payload[i].to_byte()
  }
  Bytes::from_array(out)
}

///|
/// Return the exact JWS signing input ASCII bytes (`<raw_protected>.<raw_payload>`).
pub fn CompactJws::signing_input(self : CompactJws) -> Bytes {
  ascii_jws_signing_input(self.raw_protected, self.raw_payload)
}

///|
fn decode_json_object_segment(
  b64 : StringView,
  label : String,
) -> Map[String, Json] raise JwsError {
  let raw_bytes = @crypto.base64url_decode(b64) catch {
    err => raise InvalidBase64Url(label + ": " + err.to_string())
  }
  let text = @utf8.decode(raw_bytes[:]) catch {
    _ => raise InvalidJson(label + " is not valid UTF-8")
  }
  let parsed = @json.parse(text[:], reject_duplicate_keys=true) catch {
    err => raise InvalidJson(label + ": " + err.to_string())
  }
  match parsed {
    Object(m) => m
    _ => raise InvalidJson(label + " must be a JSON object")
  }
}

///|
/// Parse a JWS Compact Serialization (`header.payload.signature`) from wire
/// components without yet verifying the signature. Rejects `alg: "none"`.
pub fn parse_jws_parts(
  raw_protected : StringView,
  raw_payload : StringView,
  raw_signature : StringView,
) -> CompactJws raise JwsError {
  if raw_protected.is_empty() ||
    raw_payload.is_empty() ||
    raw_signature.is_empty() {
    raise MalformedJws(
      "JWS protected header, payload, and signature must be non-empty",
    )
  }
  let header = decode_json_object_segment(raw_protected, "JWS header")
  let alg = match header.get("alg") {
    Some(String(a)) => a
    Some(_) => raise MalformedJws("JWS header 'alg' must be a string")
    None => raise MalformedJws("JWS header missing 'alg'")
  }
  if alg.to_lower() == "none" {
    raise AlgorithmNoneForbidden
  }
  let typ = match header.get("typ") {
    Some(String(t)) => Some(t)
    Some(_) => raise MalformedJws("JWS header 'typ' must be a string")
    None => None
  }
  let kid = match header.get("kid") {
    Some(String(k)) => Some(k)
    Some(_) => raise MalformedJws("JWS header 'kid' must be a string")
    None => None
  }
  let payload = decode_json_object_segment(raw_payload, "JWS payload")
  let signature = @crypto.base64url_decode(raw_signature) catch {
    err => raise InvalidBase64Url("JWS signature: " + err.to_string())
  }
  {
    raw_protected: raw_protected.to_owned(),
    raw_payload: raw_payload.to_owned(),
    raw_signature: raw_signature.to_owned(),
    header,
    payload,
    alg,
    typ,
    kid,
    signature,
  }
}

///|
/// Parse a JWS Compact Serialization string (`header.payload.signature`).
pub fn parse_compact_jws(token : StringView) -> CompactJws raise JwsError {
  let dot = '.'.to_int().to_uint16()
  let mut first_dot = -1
  let mut second_dot = -1
  for i in 0..<token.length() {
    if token[i] == dot {
      if first_dot < 0 {
        first_dot = i
      } else if second_dot < 0 {
        second_dot = i
      } else {
        raise MalformedJws(
          "JWS compact serialization must have exactly 3 dot-separated parts",
        )
      }
    }
  }
  if first_dot < 0 || second_dot < 0 {
    raise MalformedJws(
      "JWS compact serialization must have exactly 3 dot-separated parts",
    )
  }
  parse_jws_parts(
    token.clamped_view(start=0, end=first_dot),
    token.clamped_view(start=first_dot + 1, end=second_dot),
    token.clamped_view(start=second_dot + 1, end=token.length()),
  )
}

///|
/// Parse and cryptographically verify a `CompactJws`, checking `allowed_algs`
/// and `expected_typ` when specified.
pub fn verify_compact_jws(
  token : StringView,
  verifier : &Verifier,
  allowed_algs? : Array[String],
  expected_typ? : String,
) -> CompactJws raise JwsError {
  let parsed = parse_compact_jws(token)
  verify_parsed_jws(parsed, verifier, allowed_algs?, expected_typ?)
}

///|
/// Cryptographically verify an already parsed `CompactJws`.
pub fn verify_parsed_jws(
  parsed : CompactJws,
  verifier : &Verifier,
  allowed_algs? : Array[String],
  expected_typ? : String,
) -> CompactJws raise JwsError {
  match allowed_algs {
    Some(algs) =>
      if !algs.contains(parsed.alg) {
        raise UnsupportedAlg(
          "JWS alg '" + parsed.alg + "' is not in allowed_algs",
        )
      }
    None => ()
  }
  match expected_typ {
    Some(exp) =>
      match parsed.typ {
        Some(t) =>
          if t != exp {
            raise MalformedJws("expected typ '" + exp + "', got '" + t + "'")
          }
        None => raise MalformedJws("missing required typ '" + exp + "'")
      }
    None => ()
  }
  if !verifier.verify(
      alg=parsed.alg,
      kid=parsed.kid,
      signing_input=parsed.signing_input()[:],
      signature=parsed.signature[:],
    ) {
    raise SignatureInvalid("JWS signature verification failed")
  }
  parsed
}

///|
/// Sign a JSON payload object using `&Signer` and emit JWS Compact Serialization.
pub fn sign_compact_jws(
  payload : Map[String, Json],
  signer : &Signer,
  typ? : String,
  extra_headers? : Map[String, Json],
) -> String raise JwsError {
  let alg = signer.alg()
  if alg.to_lower() == "none" {
    raise AlgorithmNoneForbidden
  }
  let header : Map[String, Json] = Map([])
  match extra_headers {
    Some(extra) =>
      for k, v in extra {
        header[k] = v
      }
    None => ()
  }
  header["alg"] = Json::string(alg)
  match typ {
    Some(t) => header["typ"] = Json::string(t)
    None => ()
  }
  match signer.kid() {
    Some(k) => header["kid"] = Json::string(k)
    None => ()
  }
  let hdr_json = Json::object(header).stringify()
  let pay_json = Json::object(payload).stringify()
  let raw_protected = @crypto.base64url_encode(@utf8.encode(hdr_json[:])[:])
  let raw_payload = @crypto.base64url_encode(@utf8.encode(pay_json[:])[:])
  let signing_input = ascii_jws_signing_input(raw_protected, raw_payload)
  let sig = signer.sign(signing_input[:])
  let raw_sig = @crypto.base64url_encode(sig[:])
  raw_protected + "." + raw_payload + "." + raw_sig
}
