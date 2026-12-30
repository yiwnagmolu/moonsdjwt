///|
/// Severity level for offline RFC 9901 compliance and security audit findings.
#derive(Eq, Debug)
pub(all) enum AuditSeverity {
  Error
  Warning
  Info
}

///|
pub extend AuditSeverity with Eq::{equal, not_equal}

///|
pub extend AuditSeverity with @debug.Debug::{to_repr}

///|
pub fn AuditSeverity::label(self : AuditSeverity) -> String {
  match self {
    Error => "error"
    Warning => "warning"
    Info => "info"
  }
}

///|
/// Single security or conformance diagnostic emitted by `audit_token`.
#derive(Eq, Debug)
pub(all) struct AuditFinding {
  severity : AuditSeverity
  code : String
  message : String
}

///|
pub extend AuditFinding with Eq::{equal, not_equal}

///|
pub extend AuditFinding with @debug.Debug::{to_repr}

///|
pub fn AuditFinding::to_json(self : AuditFinding) -> Json {
  Json::object({
    "severity": Json::string(self.severity.label()),
    "code": Json::string(self.code),
    "message": Json::string(self.message),
  })
}

///|
/// Structural and security audit summary for a Compact or JWS JSON SD-JWT.
pub struct AuditReport {
  format : String
  issuer_alg : String
  issuer_typ : String?
  sd_alg : HashAlg
  has_key_binding : Bool
  kb_sd_hash_valid : Bool?
  disclosed_count : Int32
  total_embedded_digests : Int32
  undisclosed_or_decoy_count : Int32
  processed_payload : Map[String, Json]
  disclosures : Array[DisclosedClaimEntry]
  findings : Array[AuditFinding]
}

///|
/// Return `true` if any finding has `Error` severity.
pub fn AuditReport::has_errors(self : AuditReport) -> Bool {
  for f in self.findings {
    if f.severity == AuditSeverity::Error {
      return true
    }
  }
  false
}

///|
/// Return `true` if any finding has `Warning` or `Error` severity.
pub fn AuditReport::has_warnings(self : AuditReport) -> Bool {
  for f in self.findings {
    if f.severity == AuditSeverity::Warning ||
      f.severity == AuditSeverity::Error {
      return true
    }
  }
  false
}

///|
/// Serialize the `AuditReport` into structured JSON.
pub fn AuditReport::to_json(self : AuditReport) -> Json {
  let typ_json = match self.issuer_typ {
    Some(t) => Json::string(t)
    None => Json::null()
  }
  let kb_hash_json = match self.kb_sd_hash_valid {
    Some(b) => Json::boolean(b)
    None => Json::null()
  }
  let disc_json : Array[Json] = []
  for e in self.disclosures {
    let parent_json = match e.parent_digest {
      Some(p) => Json::string(p)
      None => Json::null()
    }
    disc_json.push(
      Json::object({
        "path": Json::string(e.path),
        "digest": Json::string(e.digest),
        "parent_digest": parent_json,
        "salt": Json::string(e.disclosure.salt),
        "value": e.disclosure.claim_value,
      }),
    )
  }
  let mut error_count = 0
  let mut warning_count = 0
  let finding_json : Array[Json] = []
  for f in self.findings {
    match f.severity {
      AuditSeverity::Error => error_count += 1
      AuditSeverity::Warning => warning_count += 1
      AuditSeverity::Info => ()
    }
    finding_json.push(f.to_json())
  }
  Json::object({
    "format": Json::string(self.format),
    "issuer_alg": Json::string(self.issuer_alg),
    "issuer_typ": typ_json,
    "sd_alg": Json::string(self.sd_alg.name()),
    "has_key_binding": Json::boolean(self.has_key_binding),
    "kb_sd_hash_valid": kb_hash_json,
    "disclosed_count": Json::number(self.disclosed_count.to_double()),
    "total_embedded_digests": Json::number(
      self.total_embedded_digests.to_double(),
    ),
    "undisclosed_or_decoy_count": Json::number(
      self.undisclosed_or_decoy_count.to_double(),
    ),
    "processed_payload": Json::object(self.processed_payload),
    "disclosures": Json::array(disc_json),
    "findings": Json::array(finding_json),
    "error_count": Json::number(error_count.to_double()),
    "warning_count": Json::number(warning_count.to_double()),
  })
}

///|
// This estimates encoded length only. Observing a salt cannot establish
// how much randomness the issuer used to generate it.
fn salt_byte_length(salt : String) -> Int32 {
  let decoded = @crypto.base64url_decode(salt[:]) catch {
    _ => return @utf8.encode(salt[:]).length()
  }
  decoded.length()
}

///|
fn audit_index_json(
  state : IndexState,
  value : Json,
  path : String,
  parent_digest : String?,
  depth : Int32,
  findings : Array[AuditFinding],
) -> Json {
  if depth > state.max_depth {
    findings.push({
      severity: Error,
      code: "RFC9901-MAX-DEPTH-EXCEEDED",
      message: "JSON nesting exceeded max depth " + state.max_depth.to_string(),
    })
    return value
  }
  match value {
    Object(obj) =>
      Json::object(
        audit_index_object(state, obj, path, parent_digest, depth, findings),
      )
    Array(arr) =>
      Json::array(
        audit_index_array(state, arr, path, parent_digest, depth, findings),
      )
    _ => value
  }
}

///|
fn audit_index_object(
  state : IndexState,
  obj : Map[String, Json],
  path : String,
  parent_digest : String?,
  depth : Int32,
  findings : Array[AuditFinding],
) -> Map[String, Json] {
  if depth > 0 && obj.contains("_sd_alg") {
    findings.push({
      severity: Error,
      code: "RFC9901-S4.1.1-NESTED-SD-ALG",
      message: "'_sd_alg' MUST NOT appear in nested object at " + path,
    })
  }
  if obj.contains("...") {
    findings.push({
      severity: Error,
      code: "RFC9901-S4.1-RESERVED-DOTS",
      message: "reserved key '...' found in non-array object at " + path,
    })
  }
  let out : Map[String, Json] = Map([])
  for k, v in obj {
    if k == "_sd" || (depth == 0 && k == "_sd_alg") {
      continue
    }
    let child_path = if path.is_empty() { k } else { path + "." + k }
    out[k] = audit_index_json(
      state,
      v,
      child_path,
      parent_digest,
      depth + 1,
      findings,
    )
  }
  match obj.get("_sd") {
    None => ()
    Some(Array(items)) =>
      for item in items {
        let digest = match item {
          String(d) => d
          _ => {
            findings.push({
              severity: Error,
              code: "RFC9901-S4.2.4-INVALID-SD-ARRAY",
              message: "non-string digest inside '_sd' at " + path,
            })
            continue
          }
        }
        if state.seen_digests.contains(digest) {
          findings.push({
            severity: Error,
            code: "RFC9901-S7.1-DUPLICATE-DIGEST",
            message: "duplicate digest '" + digest + "' in SD-JWT payload",
          })
          continue
        }
        state.seen_digests[digest] = true
        match state.disc_map.get(digest) {
          None => ()
          Some(disc) => {
            let name = match disc.claim_name {
              Some(n) => n
              None => {
                findings.push({
                  severity: Error,
                  code: "RFC9901-S7.1-DISCLOSURE-ARITY",
                  message: "2-element array disclosure matched in '_sd' for " +
                  digest,
                })
                continue
              }
            }
            if name == "_sd" || name == "..." {
              findings.push({
                severity: Error,
                code: "RFC9901-S7.1-RESERVED-CLAIM",
                message: "disclosure declares reserved claim name '" +
                name +
                "'",
              })
              continue
            }
            if out.contains(name) {
              findings.push({
                severity: Error,
                code: "RFC9901-S7.1-DUPLICATE-CLAIM",
                message: "disclosed claim '" +
                name +
                "' collides with sibling claim",
              })
              continue
            }
            state.used_digests[digest] = true
            let child_path = if path.is_empty() {
              name
            } else {
              path + "." + name
            }
            state.entries.push({
              path: child_path,
              digest,
              parent_digest,
              disclosure: disc,
            })
            out[name] = audit_index_json(
              state,
              disc.claim_value,
              child_path,
              Some(digest),
              depth + 1,
              findings,
            )
          }
        }
      }
    Some(_) =>
      findings.push({
        severity: Error,
        code: "RFC9901-S4.2.4-INVALID-SD-ARRAY",
        message: "'_sd' must be an array of strings at " + path,
      })
  }
  out
}

///|
fn audit_index_array(
  state : IndexState,
  arr : Array[Json],
  path : String,
  parent_digest : String?,
  depth : Int32,
  findings : Array[AuditFinding],
) -> Array[Json] {
  let out : Array[Json] = []
  for idx, elem in arr {
    let elem_path = path + "[" + idx.to_string() + "]"
    match elem {
      Object(m) if m.contains("...") => {
        if m.length() != 1 {
          findings.push({
            severity: Error,
            code: "RFC9901-S4.2.4.2-INVALID-DOTS-OBJECT",
            message: "array '...' object has extra keys at " + elem_path,
          })
          continue
        }
        let digest = match m.get("...") {
          Some(String(d)) => d
          _ => {
            findings.push({
              severity: Error,
              code: "RFC9901-S4.2.4.2-INVALID-DOTS-OBJECT",
              message: "array '...' value is not a string at " + elem_path,
            })
            continue
          }
        }
        if state.seen_digests.contains(digest) {
          findings.push({
            severity: Error,
            code: "RFC9901-S7.1-DUPLICATE-DIGEST",
            message: "duplicate digest '" + digest + "' in array",
          })
          continue
        }
        state.seen_digests[digest] = true
        match state.disc_map.get(digest) {
          None => ()
          Some(disc) => {
            if disc.claim_name is Some(_) {
              findings.push({
                severity: Error,
                code: "RFC9901-S7.1-DISCLOSURE-ARITY",
                message: "3-element property disclosure matched in array at " +
                elem_path,
              })
              continue
            }
            state.used_digests[digest] = true
            state.entries.push({
              path: elem_path,
              digest,
              parent_digest,
              disclosure: disc,
            })
            out.push(
              audit_index_json(
                state,
                disc.claim_value,
                elem_path,
                Some(digest),
                depth + 1,
                findings,
              ),
            )
          }
        }
      }
      _ =>
        out.push(
          audit_index_json(
            state,
            elem,
            elem_path,
            parent_digest,
            depth + 1,
            findings,
          ),
        )
    }
  }
  out
}

///|
/// Perform an offline RFC 9901 structural, digest-integrity, and Section 9
/// security hygiene audit on a Compact or JWS JSON SD-JWT / SD-JWT+KB.
pub fn audit_token(
  input : StringView,
  signature_index~ : Int32 = 0,
  max_depth~ : Int32 = 32,
) -> AuditReport raise SdJwtError {
  let trimmed = input.trim()
  let (format, pres) = if trimmed.has_prefix("{") {
    let parsed_json = parse_jws_json_serialization(trimmed)
    ("jws-json", parsed_json.to_presentation(signature_index~))
  } else {
    ("compact", parse_compact_presentation(trimmed))
  }
  let issuer_jws = @jws.parse_compact_jws(pres.issuer_jwt[:]) catch {
    err => raise map_jws_error(err)
  }
  let findings : Array[AuditFinding] = []
  match issuer_jws.typ {
    None =>
      findings.push({
        severity: Warning,
        code: "RFC9901-S9.11-MISSING-EXPLICIT-TYP",
        message: "Issuer JWT header lacks explicit 'typ' (RFC 9901 §9.11 recommends explicit '+sd-jwt' media type)",
      })
    Some(t) =>
      if t == "JWT" || t == "jwt" {
        findings.push({
          severity: Warning,
          code: "RFC9901-S9.11-GENERIC-TYP",
          message: "Issuer JWT uses generic typ '" +
          t +
          "' instead of explicit '+sd-jwt' typing",
        })
      }
  }
  let sd_alg = match issuer_jws.payload.get("_sd_alg") {
    None => HashAlg::Sha256
    Some(String(name)) => HashAlg::from_name(name)
    Some(_) => raise UnsupportedHashAlg("_sd_alg must be a string")
  }
  let disc_map : Map[String, Disclosure] = Map([])
  let seen_salts : Map[String, Bool] = Map([])
  for i, d in pres.disclosures {
    let dig = d.digest(sd_alg)
    if disc_map.contains(dig) {
      findings.push({
        severity: Error,
        code: "RFC9901-S7.1-DUPLICATE-DIGEST",
        message: "duplicate disclosure supplied for digest " + dig,
      })
    } else {
      disc_map[dig] = d
      if seen_salts.contains(d.salt) {
        findings.push({
          severity: Warning,
          code: "RFC9901-S9.3-REUSED-SALT",
          message: "disclosure at index \{i} reuses a salt from another disclosure",
        })
      }
      seen_salts[d.salt] = true
    }
    let length = salt_byte_length(d.salt)
    if length < 16 {
      findings.push({
        severity: Warning,
        // Preserve the existing code for consumers of audit reports.
        code: "RFC9901-S9.3-LOW-SALT-ENTROPY",
        message: "disclosure at index \{i} has a short salt (estimated \{length} bytes, expected at least 16)",
      })
    }
    match d.claim_name {
      Some(name) =>
        if name == "iss" || name == "exp" || name == "nbf" || name == "cnf" {
          findings.push({
            severity: Warning,
            code: "RFC9901-S9.7-CONCEALED-VALIDITY-CLAIM",
            message: "security-critical claim '" +
            name +
            "' should not be selectively disclosable (RFC 9901 §9.7)",
          })
        }
      None => ()
    }
  }
  let state : IndexState = {
    disc_map,
    seen_digests: Map([]),
    used_digests: Map([]),
    entries: [],
    max_depth,
  }
  let processed_payload = audit_index_object(
    state,
    issuer_jws.payload,
    "",
    None,
    0,
    findings,
  )
  for d in pres.disclosures {
    let dig = d.digest(sd_alg)
    if !state.used_digests.contains(dig) {
      findings.push({
        severity: Error,
        code: "RFC9901-S7.1-UNREFERENCED-DISCLOSURE",
        message: "disclosure digest '" +
        dig +
        "' is not referenced by Issuer payload or any parent disclosure",
      })
    }
  }
  if !processed_payload.contains("cnf") {
    findings.push({
      severity: Info,
      code: "RFC9901-S9.5-NO-CNF-KEY",
      message: "SD-JWT has no 'cnf' key confirmation claim (Key Binding disabled)",
    })
  }
  let total_embedded = state.seen_digests.length()
  let disclosed_count = state.used_digests.length()
  let undisclosed_or_decoy_count = total_embedded - disclosed_count
  if undisclosed_or_decoy_count == 0 {
    findings.push({
      severity: Info,
      code: "RFC9901-S10.4-NO-DECOY-DIGESTS",
      message: "presentation exposes all embedded digests (no hidden claims or decoy digests)",
    })
  }
  let kb_sd_hash_valid : Bool? = match pres.kb_jwt {
    None => None
    Some(kb_str) => {
      let mut hash_ok = false
      let kb_parsed = @jws.parse_compact_jws(kb_str[:]) catch {
        err => {
          findings.push({
            severity: Error,
            code: "RFC9901-S4.3-INVALID-KB-JWT",
            message: "failed to parse KB-JWT: " + err.to_string(),
          })
          return {
            format,
            issuer_alg: issuer_jws.alg,
            issuer_typ: issuer_jws.typ,
            sd_alg,
            has_key_binding: true,
            kb_sd_hash_valid: Some(false),
            disclosed_count,
            total_embedded_digests: total_embedded,
            undisclosed_or_decoy_count,
            processed_payload,
            disclosures: state.entries,
            findings,
          }
        }
      }
      if kb_parsed.typ != Some("kb+jwt") {
        findings.push({
          severity: Error,
          code: "RFC9901-S4.3-INVALID-KB-TYP",
          message: "KB-JWT header 'typ' must be 'kb+jwt'",
        })
      }
      if !kb_parsed.payload.contains("iat") {
        findings.push({
          severity: Error,
          code: "RFC9901-S4.3-MISSING-KB-IAT",
          message: "KB-JWT missing required 'iat' claim",
        })
      }
      match kb_parsed.payload.get("aud") {
        Some(String(_)) => ()
        _ =>
          findings.push({
            severity: Error,
            code: "RFC9901-S4.3-INVALID-KB-AUD",
            message: "KB-JWT 'aud' MUST be a single string",
          })
      }
      match kb_parsed.payload.get("nonce") {
        Some(String(_)) => ()
        _ =>
          findings.push({
            severity: Error,
            code: "RFC9901-S4.3-INVALID-KB-NONCE",
            message: "KB-JWT 'nonce' MUST be a string",
          })
      }
      match kb_parsed.payload.get("sd_hash") {
        Some(String(got)) => {
          let expected = compute_presentation_sd_hash(
            sd_alg,
            pres.issuer_jwt,
            pres.disclosures,
          )
          hash_ok = @crypto.ct_eq(
            @utf8.encode(got[:])[:],
            @utf8.encode(expected[:])[:],
          )
          if !hash_ok {
            findings.push({
              severity: Error,
              code: "RFC9901-S4.3-SD-HASH-MISMATCH",
              message: "KB-JWT 'sd_hash' does not match presented SD-JWT",
            })
          }
        }
        _ =>
          findings.push({
            severity: Error,
            code: "RFC9901-S4.3-MISSING-SD-HASH",
            message: "KB-JWT missing required 'sd_hash' claim",
          })
      }
      Some(hash_ok)
    }
  }
  {
    format,
    issuer_alg: issuer_jws.alg,
    issuer_typ: issuer_jws.typ,
    sd_alg,
    has_key_binding: pres.kb_jwt is Some(_),
    kb_sd_hash_valid,
    disclosed_count,
    total_embedded_digests: total_embedded,
    undisclosed_or_decoy_count,
    processed_payload,
    disclosures: state.entries,
    findings,
  }
}
