///|
/// Errors raised by `yiwnagmolu/moonsdjwt/jws` during JWK/JWS parsing,
/// signing, or signature verification.
#derive(Eq, Debug)
pub(all) suberror JwsError {
  InvalidJwk(String)
  MalformedJws(String)
  InvalidJson(String)
  InvalidBase64Url(String)
  AlgorithmNoneForbidden
  UnsupportedAlg(String)
  SignatureInvalid(String)
  KeyTypeMismatch(String)
}

///|
pub fn JwsError::to_string(self : JwsError) -> String {
  @debug.to_string(self)
}

///|
pub impl Show for JwsError with fn output(self, logger) {
  logger.write_string(self.to_string())
}

///|
pub extend JwsError with Eq::{equal, not_equal}

///|
pub extend JwsError with @debug.Debug::{to_repr}

///|
pub extend JwsError with Show::{output}

///|
/// Public JSON Web Key variants supported natively without external deps.
#derive(Eq, Debug)
pub(all) enum PublicJwk {
  EcP256(x~ : Bytes, y~ : Bytes, kid~ : String?)
  OkpEd25519(x~ : Bytes, kid~ : String?)
  Oct(k~ : Bytes, kid~ : String?)
}

///|
pub extend PublicJwk with Eq::{equal, not_equal}

///|
pub extend PublicJwk with @debug.Debug::{to_repr}

///|
/// Private JSON Web Key variants supported natively without external deps.
#derive(Eq, Debug)
pub(all) enum PrivateJwk {
  EcP256(x~ : Bytes, y~ : Bytes, d~ : Bytes, kid~ : String?)
  OkpEd25519(x~ : Bytes, d~ : Bytes, kid~ : String?)
  Oct(k~ : Bytes, kid~ : String?)
}

///|
pub extend PrivateJwk with Eq::{equal, not_equal}

///|
pub extend PrivateJwk with @debug.Debug::{to_repr}

///|
fn decode_b64_jwk_field(s : String, field : String) -> Bytes raise JwsError {
  @crypto.base64url_decode(s[:]) catch {
    err =>
      raise InvalidBase64Url("invalid JWK '" + field + "': " + err.to_string())
  }
}

///|
fn require_jwk_string(
  obj : Map[String, Json],
  key : String,
) -> String raise JwsError {
  match obj.get(key) {
    Some(String(v)) => v
    Some(_) => raise InvalidJwk("JWK field '" + key + "' must be a string")
    None => raise InvalidJwk("missing JWK field '" + key + "'")
  }
}

///|
fn optional_jwk_string(
  obj : Map[String, Json],
  key : String,
) -> String? raise JwsError {
  match obj.get(key) {
    Some(String(v)) => Some(v)
    Some(Null) | None => None
    Some(_) => raise InvalidJwk("JWK field '" + key + "' must be a string")
  }
}

///|
/// Parse a `PublicJwk` from a decoded `Json` value.
pub fn PublicJwk::from_json(json : Json) -> PublicJwk raise JwsError {
  let obj = match json {
    Object(m) => m
    _ => raise InvalidJwk("JWK must be a JSON object")
  }
  let kty = require_jwk_string(obj, "kty")
  let kid = optional_jwk_string(obj, "kid")
  match kty {
    "EC" => {
      let crv = require_jwk_string(obj, "crv")
      if crv != "P-256" {
        raise InvalidJwk("unsupported EC curve: " + crv)
      }
      let x = decode_b64_jwk_field(require_jwk_string(obj, "x"), "x")
      let y = decode_b64_jwk_field(require_jwk_string(obj, "y"), "y")
      if !@crypto.p256_is_valid_public(x[:], y[:]) {
        raise InvalidJwk("EC P-256 public point is invalid or off-curve")
      }
      PublicJwk::EcP256(x~, y~, kid~)
    }
    "OKP" => {
      let crv = require_jwk_string(obj, "crv")
      if crv != "Ed25519" {
        raise InvalidJwk("unsupported OKP curve: " + crv)
      }
      let x = decode_b64_jwk_field(require_jwk_string(obj, "x"), "x")
      if x.length() != 32 {
        raise InvalidJwk("Ed25519 public key 'x' must be 32 bytes")
      }
      PublicJwk::OkpEd25519(x~, kid~)
    }
    "oct" => {
      let k = decode_b64_jwk_field(require_jwk_string(obj, "k"), "k")
      if k.length() == 0 {
        raise InvalidJwk("symmetric oct JWK 'k' must not be empty")
      }
      PublicJwk::Oct(k~, kid~)
    }
    _ => raise InvalidJwk("unsupported JWK kty: " + kty)
  }
}

///|
/// Parse a `PublicJwk` from a JSON string.
pub fn PublicJwk::parse(text : StringView) -> PublicJwk raise JwsError {
  let j = @json.parse(text, reject_duplicate_keys=true) catch {
    err => raise InvalidJson("invalid JWK JSON: " + err.to_string())
  }
  PublicJwk::from_json(j)
}

///|
/// Convert a `PublicJwk` to its `Json` object representation.
pub fn PublicJwk::to_json(self : PublicJwk) -> Json {
  let obj : Map[String, Json] = Map([])
  match self {
    EcP256(x~, y~, kid~) => {
      obj["kty"] = Json::string("EC")
      obj["crv"] = Json::string("P-256")
      obj["x"] = Json::string(@crypto.base64url_encode(x[:]))
      obj["y"] = Json::string(@crypto.base64url_encode(y[:]))
      match kid {
        Some(v) => obj["kid"] = Json::string(v)
        None => ()
      }
    }
    OkpEd25519(x~, kid~) => {
      obj["kty"] = Json::string("OKP")
      obj["crv"] = Json::string("Ed25519")
      obj["x"] = Json::string(@crypto.base64url_encode(x[:]))
      match kid {
        Some(v) => obj["kid"] = Json::string(v)
        None => ()
      }
    }
    Oct(k~, kid~) => {
      obj["kty"] = Json::string("oct")
      obj["k"] = Json::string(@crypto.base64url_encode(k[:]))
      match kid {
        Some(v) => obj["kid"] = Json::string(v)
        None => ()
      }
    }
  }
  Json::object(obj)
}

///|
/// Return the optional `kid` of a `PublicJwk`.
pub fn PublicJwk::kid(self : PublicJwk) -> String? {
  match self {
    EcP256(kid~, ..) | OkpEd25519(kid~, ..) | Oct(kid~, ..) => kid
  }
}

///|
/// Parse a `PrivateJwk` from a decoded `Json` value.
pub fn PrivateJwk::from_json(json : Json) -> PrivateJwk raise JwsError {
  let obj = match json {
    Object(m) => m
    _ => raise InvalidJwk("JWK must be a JSON object")
  }
  let kty = require_jwk_string(obj, "kty")
  let kid = optional_jwk_string(obj, "kid")
  match kty {
    "EC" => {
      let crv = require_jwk_string(obj, "crv")
      if crv != "P-256" {
        raise InvalidJwk("unsupported EC curve: " + crv)
      }
      let d = decode_b64_jwk_field(require_jwk_string(obj, "d"), "d")
      let (derived_x, derived_y) = @crypto.p256_public_from_private(d[:]) catch {
        err => raise InvalidJwk(err.to_string())
      }
      match optional_jwk_string(obj, "x") {
        Some(xs) => {
          let x = decode_b64_jwk_field(xs, "x")
          if x != derived_x {
            raise InvalidJwk("EC P-256 'x' does not match private scalar 'd'")
          }
        }
        None => ()
      }
      match optional_jwk_string(obj, "y") {
        Some(ys) => {
          let y = decode_b64_jwk_field(ys, "y")
          if y != derived_y {
            raise InvalidJwk("EC P-256 'y' does not match private scalar 'd'")
          }
        }
        None => ()
      }
      PrivateJwk::EcP256(x=derived_x, y=derived_y, d~, kid~)
    }
    "OKP" => {
      let crv = require_jwk_string(obj, "crv")
      if crv != "Ed25519" {
        raise InvalidJwk("unsupported OKP curve: " + crv)
      }
      let d = decode_b64_jwk_field(require_jwk_string(obj, "d"), "d")
      let derived_x = @crypto.ed25519_public_from_seed(d[:]) catch {
        err => raise InvalidJwk(err.to_string())
      }
      match optional_jwk_string(obj, "x") {
        Some(xs) => {
          let x = decode_b64_jwk_field(xs, "x")
          if x != derived_x {
            raise InvalidJwk("Ed25519 'x' does not match private seed 'd'")
          }
        }
        None => ()
      }
      PrivateJwk::OkpEd25519(x=derived_x, d~, kid~)
    }
    "oct" => {
      let k = decode_b64_jwk_field(require_jwk_string(obj, "k"), "k")
      if k.length() == 0 {
        raise InvalidJwk("symmetric oct JWK 'k' must not be empty")
      }
      PrivateJwk::Oct(k~, kid~)
    }
    _ => raise InvalidJwk("unsupported JWK kty: " + kty)
  }
}

///|
/// Parse a `PrivateJwk` from a JSON string.
pub fn PrivateJwk::parse(text : StringView) -> PrivateJwk raise JwsError {
  let j = @json.parse(text, reject_duplicate_keys=true) catch {
    err => raise InvalidJson("invalid JWK JSON: " + err.to_string())
  }
  PrivateJwk::from_json(j)
}

///|
/// Derive the public key portion of a `PrivateJwk`.
pub fn PrivateJwk::to_public(self : PrivateJwk) -> PublicJwk {
  match self {
    EcP256(x~, y~, kid~, ..) => PublicJwk::EcP256(x~, y~, kid~)
    OkpEd25519(x~, kid~, ..) => PublicJwk::OkpEd25519(x~, kid~)
    Oct(k~, kid~) => PublicJwk::Oct(k~, kid~)
  }
}

///|
/// Convert a `PrivateJwk` to its `Json` object representation.
pub fn PrivateJwk::to_json(self : PrivateJwk) -> Json {
  let obj : Map[String, Json] = Map([])
  match self {
    EcP256(x~, y~, d~, kid~) => {
      obj["kty"] = Json::string("EC")
      obj["crv"] = Json::string("P-256")
      obj["x"] = Json::string(@crypto.base64url_encode(x[:]))
      obj["y"] = Json::string(@crypto.base64url_encode(y[:]))
      obj["d"] = Json::string(@crypto.base64url_encode(d[:]))
      match kid {
        Some(v) => obj["kid"] = Json::string(v)
        None => ()
      }
    }
    OkpEd25519(x~, d~, kid~) => {
      obj["kty"] = Json::string("OKP")
      obj["crv"] = Json::string("Ed25519")
      obj["x"] = Json::string(@crypto.base64url_encode(x[:]))
      obj["d"] = Json::string(@crypto.base64url_encode(d[:]))
      match kid {
        Some(v) => obj["kid"] = Json::string(v)
        None => ()
      }
    }
    Oct(k~, kid~) => {
      obj["kty"] = Json::string("oct")
      obj["k"] = Json::string(@crypto.base64url_encode(k[:]))
      match kid {
        Some(v) => obj["kid"] = Json::string(v)
        None => ()
      }
    }
  }
  Json::object(obj)
}

///|
/// Extract an RFC 7800 Section 3.2 `cnf.jwk` Holder confirmation public key
/// from a JWT payload object, returning `None` if no `cnf.jwk` is present.
pub fn extract_cnf_jwk(
  payload : Map[String, Json],
) -> PublicJwk? raise JwsError {
  match payload.get("cnf") {
    None | Some(Null) => None
    Some(Object(cnf_map)) =>
      match cnf_map.get("jwk") {
        None | Some(Null) => None
        Some(jwk_json) => Some(PublicJwk::from_json(jwk_json))
      }
    Some(_) => raise InvalidJwk("'cnf' claim must be a JSON object")
  }
}
