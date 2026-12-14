///|
/// An RFC 9901 Section 4.2 Disclosure item.
///
/// `encoded` preserves the exact base64url source string (source-string
/// hardening per Appendix B) so digest calculation is invariant to JSON
/// formatting/whitespace variations.
#derive(Eq, Debug)
pub(all) struct Disclosure {
  encoded : String
  salt : String
  claim_name : String?
  claim_value : Json
}

///|
pub extend Disclosure with Eq::{equal, not_equal}

///|
pub extend Disclosure with @debug.Debug::{to_repr}

///|
/// Parse and validate a base64url-encoded Disclosure string per RFC 9901 §4.2.
///
/// Accepts either a 2-element array `[salt, value]` (array element) or a
/// 3-element array `[salt, claim_name, value]` (object property), rejecting
/// reserved claim names `_sd` and `...`.
pub fn Disclosure::parse(encoded : StringView) -> Disclosure raise SdJwtError {
  if encoded.is_empty() {
    raise InvalidDisclosureFormat("disclosure must not be empty")
  }
  let raw_bytes = @crypto.base64url_decode(encoded) catch {
    err => raise InvalidBase64Url("disclosure base64url: " + err.to_string())
  }
  let text = @utf8.decode(raw_bytes[:]) catch {
    _ => raise InvalidDisclosureFormat("disclosure payload is not valid UTF-8")
  }
  let parsed = @json.parse(text[:], reject_duplicate_keys=true) catch {
    err => raise InvalidJson("disclosure JSON: " + err.to_string())
  }
  let arr = match parsed {
    Array(items) => items
    _ => raise InvalidDisclosureFormat("disclosure must decode to a JSON array")
  }
  if arr.length() == 2 {
    let salt = match arr[0] {
      String(s) => s
      _ =>
        raise InvalidDisclosureFormat(
          "disclosure salt (element 0) must be a string",
        )
    }
    {
      encoded: encoded.to_owned(),
      salt,
      claim_name: None,
      claim_value: arr[1],
    }
  } else if arr.length() == 3 {
    let salt = match arr[0] {
      String(s) => s
      _ =>
        raise InvalidDisclosureFormat(
          "disclosure salt (element 0) must be a string",
        )
    }
    let name = match arr[1] {
      String(n) => n
      _ =>
        raise InvalidDisclosureFormat(
          "disclosure claim name (element 1) must be a string",
        )
    }
    if name == "_sd" || name == "..." {
      raise ReservedClaimName(name)
    }
    {
      encoded: encoded.to_owned(),
      salt,
      claim_name: Some(name),
      claim_value: arr[2],
    }
  } else {
    raise InvalidDisclosureFormat(
      "disclosure JSON array must have 2 or 3 elements, got " +
      arr.length().to_string(),
    )
  }
}

///|
/// Construct a Disclosure for an object property `[salt, claim_name, claim_value]`.
pub fn Disclosure::new_property(
  salt~ : String,
  name~ : String,
  value~ : Json,
) -> Disclosure raise SdJwtError {
  if name == "_sd" || name == "..." {
    raise ReservedClaimName(name)
  }
  let json_text = Json::array([Json::string(salt), Json::string(name), value]).stringify()
  let encoded = @crypto.base64url_encode(@utf8.encode(json_text[:])[:])
  { encoded, salt, claim_name: Some(name), claim_value: value, }
}

///|
/// Construct a Disclosure for an array element `[salt, claim_value]`.
pub fn Disclosure::new_element(salt~ : String, value~ : Json) -> Disclosure {
  let json_text = Json::array([Json::string(salt), value]).stringify()
  let encoded = @crypto.base64url_encode(@utf8.encode(json_text[:])[:])
  { encoded, salt, claim_name: None, claim_value: value, }
}

///|
/// Compute the base64url-encoded digest of this Disclosure under `alg`
/// (RFC 9901 Section 4.2.3).
pub fn Disclosure::digest(self : Disclosure, alg : HashAlg) -> String {
  alg.hash_ascii_b64url(self.encoded[:])
}
