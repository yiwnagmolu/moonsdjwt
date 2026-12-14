///|
/// Parsed SD-JWT or SD-JWT+KB presentation (before or after cryptographic
/// verification).
#derive(Eq, Debug)
pub(all) struct SdJwtPresentation {
  issuer_jwt : String
  disclosures : Array[Disclosure]
  kb_jwt : String?
}

///|
pub extend SdJwtPresentation with Eq::{equal, not_equal}

///|
pub extend SdJwtPresentation with @debug.Debug::{to_repr}

///|
fn is_three_part_compact_jws(token : StringView) -> Bool {
  let mut dots = 0
  let mut seg_len = 0
  for ch in token {
    if ch == '.' {
      if seg_len == 0 || dots >= 2 {
        return false
      }
      dots += 1
      seg_len = 0
    } else {
      seg_len += 1
    }
  }
  dots == 2 && seg_len > 0
}

///|
/// Parse an SD-JWT or SD-JWT+KB in RFC 9901 Compact Serialization:
/// - SD-JWT: `<Issuer-signed JWT>~<D1>~...~<DN>~` (must end with `~`)
/// - SD-JWT+KB: `<Issuer-signed JWT>~<D1>~...~<DN>~<KB-JWT>`
pub fn parse_compact_presentation(
  compact : StringView,
) -> SdJwtPresentation raise SdJwtError {
  if !compact.contains("~") {
    raise MalformedCompact(
      "SD-JWT compact serialization must contain '~' separator",
    )
  }
  let parts : Array[StringView] = compact.split("~").collect()
  if parts.length() < 2 {
    raise MalformedCompact("SD-JWT must contain at least '<jwt>~'")
  }
  let issuer_jwt = parts[0].to_owned()
  if !is_three_part_compact_jws(issuer_jwt[:]) {
    raise MalformedCompact("Issuer-signed JWT must be a 3-part compact JWS")
  }
  let last_idx = parts.length() - 1
  let last = parts[last_idx]
  let kb_jwt : String? = if last.is_empty() {
    None
  } else {
    if !is_three_part_compact_jws(last) {
      raise MalformedCompact(
        "trailing segment is neither empty (for SD-JWT) nor a 3-part KB-JWT",
      )
    }
    Some(last.to_owned())
  }
  let disclosures : Array[Disclosure] = []
  for i in 1..<last_idx {
    let seg = parts[i]
    if seg.is_empty() {
      raise MalformedCompact(
        "empty disclosure segment at index " + i.to_string(),
      )
    }
    disclosures.push(Disclosure::parse(seg))
  }
  { issuer_jwt, disclosures, kb_jwt, }
}

///|
/// Format an `SdJwtPresentation` into RFC 9901 Compact Serialization.
pub fn SdJwtPresentation::to_compact(self : SdJwtPresentation) -> String {
  let sb = StringBuilder()
  sb.write_string(self.issuer_jwt)
  sb.write_char('~')
  for d in self.disclosures {
    sb.write_string(d.encoded)
    sb.write_char('~')
  }
  match self.kb_jwt {
    Some(kb) => sb.write_string(kb)
    None => ()
  }
  sb.to_string()
}

///|
/// A signature object within RFC 9901 Section 8 JWS JSON Serialization.
#derive(Eq, Debug)
pub(all) struct JwsSignatureEntry {
  protected_b64 : String
  signature_b64 : String
  header : Map[String, Json]?
}

///|
pub extend JwsSignatureEntry with Eq::{equal, not_equal}

///|
pub extend JwsSignatureEntry with @debug.Debug::{to_repr}

///|
/// RFC 9901 Section 8 Flattened or General JWS JSON Serialization container.
#derive(Eq, Debug)
pub(all) struct SdJwtJsonSerialization {
  payload_b64 : String
  signatures : Array[JwsSignatureEntry]
  disclosures : Array[Disclosure]
  kb_jwt : String?
}

///|
pub extend SdJwtJsonSerialization with Eq::{equal, not_equal}

///|
pub extend SdJwtJsonSerialization with @debug.Debug::{to_repr}

///|
fn parse_unprotected_sd_header(
  header_json : Json,
  allow_sd_fields : Bool,
) -> (Map[String, Json], Array[Disclosure], String?) raise SdJwtError {
  let obj = match header_json {
    Object(m) => m
    _ =>
      raise InvalidJwsJsonSerialization(
        "JWS unprotected header must be a JSON object",
      )
  }
  let disclosures : Array[Disclosure] = []
  match obj.get("disclosures") {
    None => ()
    Some(val) => {
      if !allow_sd_fields {
        raise InvalidJwsJsonSerialization(
          "'disclosures' MUST NOT appear outside the first signature's unprotected header (RFC 9901 §8.3)",
        )
      }
      let arr = match val {
        Array(a) => a
        _ =>
          raise InvalidJwsJsonSerialization(
            "'disclosures' header must be an array of strings",
          )
      }
      for item in arr {
        match item {
          String(s) => disclosures.push(Disclosure::parse(s[:]))
          _ =>
            raise InvalidJwsJsonSerialization(
              "each entry in 'disclosures' header must be a string",
            )
        }
      }
    }
  }
  let kb_jwt : String? = match obj.get("kb_jwt") {
    None => None
    Some(val) => {
      if !allow_sd_fields {
        raise InvalidJwsJsonSerialization(
          "'kb_jwt' MUST NOT appear outside the first signature's unprotected header (RFC 9901 §8.3)",
        )
      }
      match val {
        String(s) => {
          if !is_three_part_compact_jws(s[:]) {
            raise InvalidJwsJsonSerialization(
              "'kb_jwt' header must be a compact JWS",
            )
          }
          Some(s)
        }
        _ =>
          raise InvalidJwsJsonSerialization("'kb_jwt' header must be a string")
      }
    }
  }
  (obj, disclosures, kb_jwt)
}

///|
fn require_non_empty_json_string(
  obj : Map[String, Json],
  key : String,
  ctx : String,
) -> String raise SdJwtError {
  match obj.get(key) {
    Some(String(s)) =>
      if s.is_empty() {
        raise InvalidJwsJsonSerialization(
          ctx + " '" + key + "' must not be empty",
        )
      } else {
        s
      }
    Some(_) =>
      raise InvalidJwsJsonSerialization(ctx + " '" + key + "' must be a string")
    None =>
      raise InvalidJwsJsonSerialization(
        ctx + " missing required field '" + key + "'",
      )
  }
}

///|
/// Parse an RFC 9901 Section 8 Flattened (§8.2) or General (§8.3) JWS JSON
/// Serialization SD-JWT / SD-JWT+KB.
pub fn parse_jws_json_serialization(
  json_text : StringView,
) -> SdJwtJsonSerialization raise SdJwtError {
  let root = @json.parse(json_text, reject_duplicate_keys=true) catch {
    err => raise InvalidJson("JWS JSON serialization: " + err.to_string())
  }
  let obj = match root {
    Object(m) => m
    _ =>
      raise InvalidJwsJsonSerialization(
        "JWS JSON serialization root must be a JSON object",
      )
  }
  let payload_b64 = require_non_empty_json_string(
    obj, "payload", "JWS JSON serialization",
  )
  match obj.get("signatures") {
    Some(Array(sig_arr)) => {
      if obj.contains("protected") || obj.contains("signature") {
        raise InvalidJwsJsonSerialization(
          "General JWS JSON serialization must not contain top-level 'protected' or 'signature'",
        )
      }
      if sig_arr.is_empty() {
        raise InvalidJwsJsonSerialization(
          "General JWS JSON 'signatures' array must not be empty",
        )
      }
      let signatures : Array[JwsSignatureEntry] = []
      let mut out_disclosures : Array[Disclosure] = []
      let mut out_kb : String? = None
      for i, item in sig_arr {
        let entry_obj = match item {
          Object(m) => m
          _ =>
            raise InvalidJwsJsonSerialization(
              "each entry in 'signatures' must be a JSON object",
            )
        }
        let protected_b64 = require_non_empty_json_string(
          entry_obj, "protected", "JWS signature entry",
        )
        let signature_b64 = require_non_empty_json_string(
          entry_obj, "signature", "JWS signature entry",
        )
        let header : Map[String, Json]? = match entry_obj.get("header") {
          None => None
          Some(hjson) => {
            let (hmap, discs, kb) = parse_unprotected_sd_header(hjson, i == 0)
            if i == 0 {
              out_disclosures = discs
              out_kb = kb
            }
            Some(hmap)
          }
        }
        signatures.push({ protected_b64, signature_b64, header, })
      }
      { payload_b64, signatures, disclosures: out_disclosures, kb_jwt: out_kb, }
    }
    Some(_) =>
      raise InvalidJwsJsonSerialization("'signatures' must be a JSON array")
    None => {
      let protected_b64 = require_non_empty_json_string(
        obj, "protected", "Flattened JWS JSON serialization",
      )
      let signature_b64 = require_non_empty_json_string(
        obj, "signature", "Flattened JWS JSON serialization",
      )
      let mut out_disclosures : Array[Disclosure] = []
      let mut out_kb : String? = None
      let header : Map[String, Json]? = match obj.get("header") {
        None => None
        Some(hjson) => {
          let (hmap, discs, kb) = parse_unprotected_sd_header(hjson, true)
          out_disclosures = discs
          out_kb = kb
          Some(hmap)
        }
      }
      {
        payload_b64,
        signatures: [{ protected_b64, signature_b64, header, }],
        disclosures: out_disclosures,
        kb_jwt: out_kb,
      }
    }
  }
}

///|
/// Project a signature entry from JWS JSON Serialization into a canonical
/// `SdJwtPresentation` for verification and RFC 9901 Section 8.1 `sd_hash`
/// computation.
pub fn SdJwtJsonSerialization::to_presentation(
  self : SdJwtJsonSerialization,
  signature_index~ : Int32 = 0,
) -> SdJwtPresentation raise SdJwtError {
  if signature_index < 0 || signature_index >= self.signatures.length() {
    raise InvalidJwsJsonSerialization(
      "signature_index out of bounds: " + signature_index.to_string(),
    )
  }
  let entry = self.signatures[signature_index]
  let issuer_jwt = entry.protected_b64 +
    "." +
    self.payload_b64 +
    "." +
    entry.signature_b64
  { issuer_jwt, disclosures: self.disclosures, kb_jwt: self.kb_jwt, }
}

///|
fn build_sd_json_header(
  pres : SdJwtPresentation,
  extra_header : Map[String, Json]?,
) -> Map[String, Json] {
  let hdr : Map[String, Json] = Map([])
  match extra_header {
    Some(extra) =>
      for k, v in extra {
        hdr[k] = v
      }
    None => ()
  }
  let disc_arr : Array[Json] = []
  for d in pres.disclosures {
    disc_arr.push(Json::string(d.encoded))
  }
  hdr["disclosures"] = Json::array(disc_arr)
  match pres.kb_jwt {
    Some(kb) => hdr["kb_jwt"] = Json::string(kb)
    None => ()
  }
  hdr
}

///|
/// Convert an `SdJwtPresentation` into RFC 9901 Section 8.2 Flattened JWS JSON
/// Serialization.
pub fn SdJwtPresentation::to_flattened_jws_json(
  self : SdJwtPresentation,
  extra_header? : Map[String, Json],
) -> Json raise SdJwtError {
  let parsed = @jws.parse_compact_jws(self.issuer_jwt[:]) catch {
    err => raise map_jws_error(err)
  }
  let hdr = build_sd_json_header(self, extra_header)
  let root : Map[String, Json] = {
    "payload": Json::string(parsed.raw_payload),
    "protected": Json::string(parsed.raw_protected),
    "signature": Json::string(parsed.raw_signature),
    "header": Json::object(hdr),
  }
  Json::object(root)
}

///|
/// Convert an `SdJwtPresentation` into a single-signature RFC 9901 Section 8.3
/// General JWS JSON Serialization.
pub fn SdJwtPresentation::to_general_jws_json(
  self : SdJwtPresentation,
  extra_header? : Map[String, Json],
) -> Json raise SdJwtError {
  let parsed = @jws.parse_compact_jws(self.issuer_jwt[:]) catch {
    err => raise map_jws_error(err)
  }
  let hdr = build_sd_json_header(self, extra_header)
  let sig_entry : Map[String, Json] = {
    "protected": Json::string(parsed.raw_protected),
    "signature": Json::string(parsed.raw_signature),
    "header": Json::object(hdr),
  }
  Json::object({
    "payload": Json::string(parsed.raw_payload),
    "signatures": Json::array([Json::object(sig_entry)]),
  })
}

///|
/// Serialize an `SdJwtJsonSerialization` as RFC 9901 Section 8.3 General JWS
/// JSON Serialization.
pub fn SdJwtJsonSerialization::to_general_jws_json(
  self : SdJwtJsonSerialization,
) -> Json {
  let sig_arr : Array[Json] = []
  for i, entry in self.signatures {
    let item : Map[String, Json] = {
      "protected": Json::string(entry.protected_b64),
      "signature": Json::string(entry.signature_b64),
    }
    let hdr : Map[String, Json] = Map([])
    match entry.header {
      Some(existing) =>
        for k, v in existing {
          if k != "disclosures" && k != "kb_jwt" {
            hdr[k] = v
          }
        }
      None => ()
    }
    if i == 0 {
      let disc_arr : Array[Json] = []
      for d in self.disclosures {
        disc_arr.push(Json::string(d.encoded))
      }
      if !disc_arr.is_empty() {
        hdr["disclosures"] = Json::array(disc_arr)
      }
      match self.kb_jwt {
        Some(kb) => hdr["kb_jwt"] = Json::string(kb)
        None => ()
      }
    }
    if !hdr.is_empty() {
      item["header"] = Json::object(hdr)
    }
    sig_arr.push(Json::object(item))
  }
  Json::object({
    "payload": Json::string(self.payload_b64),
    "signatures": Json::array(sig_arr),
  })
}
