///|
/// Parameters for signing an RFC 9901 Section 4.3 Key Binding JWT (`kb+jwt`).
pub(all) struct KeyBindingRequest {
  signer : &@jws.Signer
  aud : String
  nonce : String
  iat : Int64
}

///|
/// A disclosed claim indexed by its canonical JSON path and optional parent
/// Disclosure digest (to resolve RFC 9901 §7.2 recursive disclosure dependencies).
pub(all) struct DisclosedClaimEntry {
  path : String
  digest : String
  parent_digest : String?
  disclosure : Disclosure
}

///|
/// Holder's parsed and indexed SD-JWT credential ready for minimal-claim
/// presentation (`present`).
pub struct HolderCredential {
  issuer_jwt : String
  sd_alg : HashAlg
  processed_payload : Map[String, Json]
  entries : Array[DisclosedClaimEntry]
}

///|
priv struct IndexState {
  disc_map : Map[String, Disclosure]
  seen_digests : Map[String, Bool]
  used_digests : Map[String, Bool]
  entries : Array[DisclosedClaimEntry]
  max_depth : Int32
}

///|
fn index_json(
  state : IndexState,
  value : Json,
  path : String,
  parent_digest : String?,
  depth : Int32,
) -> Json raise SdJwtError {
  if depth > state.max_depth {
    raise MaxDepthExceeded(depth)
  }
  match value {
    Object(obj) =>
      Json::object(index_object(state, obj, path, parent_digest, depth))
    Array(arr) =>
      Json::array(index_array(state, arr, path, parent_digest, depth))
    _ => value
  }
}

///|
fn index_object(
  state : IndexState,
  obj : Map[String, Json],
  path : String,
  parent_digest : String?,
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
    let child_path = if path.is_empty() { k } else { path + "." + k }
    out[k] = index_json(state, v, child_path, parent_digest, depth + 1)
  }
  match obj.get("_sd") {
    None => ()
    Some(Array(items)) =>
      for item in items {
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
                  "2-element array disclosure cannot satisfy object property '_sd'",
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
            out[name] = index_json(
              state,
              disc.claim_value,
              child_path,
              Some(digest),
              depth + 1,
            )
          }
        }
      }
    Some(_) =>
      raise InvalidSdArray("'_sd' claim must be an array of digest strings")
  }
  out
}

///|
fn index_array(
  state : IndexState,
  arr : Array[Json],
  path : String,
  parent_digest : String?,
  depth : Int32,
) -> Array[Json] raise SdJwtError {
  if depth > state.max_depth {
    raise MaxDepthExceeded(depth)
  }
  let out : Array[Json] = []
  for idx, elem in arr {
    let elem_path = path + "[" + idx.to_string() + "]"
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
                  "3-element property disclosure cannot satisfy array '...'",
                )
              None => ()
            }
            state.used_digests[digest] = true
            state.entries.push({
              path: elem_path,
              digest,
              parent_digest,
              disclosure: disc,
            })
            out.push(
              index_json(
                state,
                disc.claim_value,
                elem_path,
                Some(digest),
                depth + 1,
              ),
            )
          }
        }
      }
      _ =>
        out.push(index_json(state, elem, elem_path, parent_digest, depth + 1))
    }
  }
  out
}

///|
fn build_holder_credential(
  pres : SdJwtPresentation,
  issuer_jws : @jws.CompactJws,
  max_depth : Int32,
) -> HolderCredential raise SdJwtError {
  let sd_alg = match issuer_jws.payload.get("_sd_alg") {
    None => HashAlg::Sha256
    Some(String(name)) => HashAlg::from_name(name)
    Some(_) => raise UnsupportedHashAlg("_sd_alg claim must be a string")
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
  let state : IndexState = {
    disc_map,
    seen_digests: Map([]),
    used_digests: Map([]),
    entries: [],
    max_depth,
  }
  let processed_payload = index_object(state, issuer_jws.payload, "", None, 0)
  if state.used_digests.length() != pres.disclosures.length() {
    for dig in digests {
      if !state.used_digests.contains(dig) {
        raise UnreferencedDisclosure(dig)
      }
    }
  }
  {
    issuer_jwt: pres.issuer_jwt,
    sd_alg,
    processed_payload,
    entries: state.entries,
  }
}

///|
fn parse_holder_input_presentation(
  input : StringView,
) -> SdJwtPresentation raise SdJwtError {
  let trimmed = input.trim()
  let pres = if trimmed.has_prefix("{") {
    parse_jws_json_serialization(trimmed).to_presentation()
  } else {
    parse_compact_presentation(trimmed)
  }
  if pres.kb_jwt is Some(_) {
    raise UnexpectedKeyBinding
  }
  pres
}

///|
/// Receive and verify an SD-JWT credential (Compact or Section 8 JWS JSON
/// Serialization) as a Holder per RFC 9901 Section 7.2.
///
/// Enforces the normative §7.2 rule: if the received token is already an
/// `SD-JWT+KB` (carries a Key Binding JWT), it MUST be rejected with
/// `UnexpectedKeyBinding`.
pub fn HolderCredential::receive(
  input : StringView,
  issuer_verifier : &@jws.Verifier,
  policy~ : VerificationPolicy = VerificationPolicy::default(),
) -> HolderCredential raise SdJwtError {
  let pres = parse_holder_input_presentation(input)
  let issuer_jws = @jws.parse_compact_jws(pres.issuer_jwt[:]) catch {
    err => raise map_jws_error(err)
  }
  let _ = verify_parsed_sd_jwt_presentation(
    pres,
    issuer_jws,
    issuer_verifier,
    policy~,
  )
  build_holder_credential(pres, issuer_jws, policy.max_depth)
}

///|
/// Parse an SD-JWT credential (Compact or Section 8 JWS JSON Serialization)
/// into a `HolderCredential` without verifying the Issuer signature. Still
/// rejects `SD-JWT+KB` and validates the entire Disclosure digest tree.
pub fn HolderCredential::from_unverified(
  input : StringView,
  max_depth~ : Int32 = 32,
) -> HolderCredential raise SdJwtError {
  let pres = parse_holder_input_presentation(input)
  let issuer_jws = @jws.parse_compact_jws(pres.issuer_jwt[:]) catch {
    err => raise map_jws_error(err)
  }
  build_holder_credential(pres, issuer_jws, max_depth)
}

///|
/// List all selectively disclosable claim paths inside this credential.
pub fn HolderCredential::disclosed_paths(
  self : HolderCredential,
) -> Array[String] {
  self.entries.map(fn(e) { e.path })
}

///|
fn entry_matches_selector(entry_path : String, selector : String) -> Bool {
  if selector == "*" {
    return true
  }
  if selector.has_suffix(".*") {
    let plen = selector.length() - 2
    let prefix = selector.clamped_view(start=0, end=plen)
    return entry_path.length() > plen &&
      entry_path[plen] == '.'.to_int().to_uint16() &&
      entry_path.clamped_view(start=0, end=plen) == prefix
  }
  if selector.has_suffix("[*]") {
    let plen = selector.length() - 3
    let prefix = selector.clamped_view(start=0, end=plen)
    return entry_path.length() > plen &&
      entry_path[plen] == '['.to_int().to_uint16() &&
      entry_path.clamped_view(start=0, end=plen) == prefix
  }
  entry_path == selector
}

///|
/// Select Disclosures matching `selected_paths` AND automatically include any
/// ancestor Disclosures required by RFC 9901 §7.2 Step 2b (for recursive
/// disclosures).
pub fn HolderCredential::select_disclosures(
  self : HolderCredential,
  selected_paths : Array[String],
) -> Array[Disclosure] raise SdJwtError {
  self.collect_disclosures(selected_paths, None)
}

///|
fn HolderCredential::collect_disclosures(
  self : HolderCredential,
  selected_paths : Array[String],
  automatic_paths : Array[String]?,
) -> Array[Disclosure] raise SdJwtError {
  if selected_paths.is_empty() {
    return []
  }
  // Index exact selectors once. Only wildcard selectors need prefix matching.
  let matched : Map[String, Bool] = Map([])
  let wildcards : Array[String] = []
  for sel in selected_paths {
    if sel.is_empty() {
      raise InvalidClaimPath("empty selector in selected_paths")
    }
    if matched.contains(sel) {
      continue
    }
    matched[sel] = false
    if sel == "*" || sel.has_suffix(".*") || sel.has_suffix("[*]") {
      wildcards.push(sel)
    }
  }
  let parents : Map[String, Bool] = Map([])
  let out : Array[Disclosure] = []
  // Parents are indexed before their children. Walking backwards propagates
  // each selected child's dependency exactly once, even for shared ancestors.
  for i = self.entries.length() - 1; i >= 0; i = i - 1 {
    let entry = self.entries[i]
    let mut explicit = false
    if matched.contains(entry.path) {
      matched[entry.path] = true
      explicit = true
    }
    for sel in wildcards {
      if entry_matches_selector(entry.path, sel) {
        matched[sel] = true
        explicit = true
      }
    }
    if !explicit {
      if parents.is_empty() || !parents.contains(entry.digest) {
        continue
      }
      if automatic_paths is Some(paths) {
        paths.push(entry.path)
      }
    }
    out.push(entry.disclosure)
    if entry.parent_digest is Some(parent) {
      parents[parent] = true
    }
  }
  for sel in selected_paths {
    if matched.get(sel) != Some(true) {
      raise InvalidClaimPath("no disclosure matches path selector: " + sel)
    }
  }
  // Restore credential discovery order (parent before child).
  out.rev_in_place()
  if automatic_paths is Some(paths) {
    paths.rev_in_place()
  }
  out
}

///|
/// The payload visible after disclosure, including cleartext claims.
/// Paths use the original array indices, while processed_payload omits
/// undisclosed array elements. automatic_paths is a subset of disclosed_paths.
pub struct PresentationPreview {
  disclosed_paths : Array[String]
  automatic_paths : Array[String]
  processed_payload : Map[String, Json]
}

///|
/// Preview the selection without signing a KB-JWT or emitting a token.
/// This does not authenticate the issuer. Use receive before preview when
/// the issuer signature must be checked.
pub fn HolderCredential::preview(
  self : HolderCredential,
  selected_paths : Array[String],
  max_depth~ : Int32 = 32,
) -> PresentationPreview raise SdJwtError {
  self.prepare(selected_paths, max_depth~).preview
}

///|
/// A selection ready for review. Only the private snapshot is used for
/// signing. Treat the preview as read-only display data and discard this
/// object whenever the holder changes their selection.
pub struct PreparedPresentation {
  preview : PresentationPreview
  priv issuer_jwt : String
  priv sd_alg : HashAlg
  priv selected : Array[Disclosure]
}

///|
/// Resolve paths once, without invoking a signer. Use receive first to
/// authenticate the issuer. Supply the key binding at confirmation time.
pub fn HolderCredential::prepare(
  self : HolderCredential,
  selected_paths : Array[String],
  max_depth~ : Int32 = 32,
) -> PreparedPresentation raise SdJwtError {
  let automatic_paths : Array[String] = []
  let disclosures = self.collect_disclosures(
    selected_paths,
    Some(automatic_paths),
  )
  // Nested JSON in public wallet entries is mutable. Read the same encoded
  // values that will be serialized, even if a caller edited a decoded value.
  for i, disclosure in disclosures {
    disclosures[i] = Disclosure::parse(disclosure.encoded[:])
  }
  let issuer_jws = @jws.parse_compact_jws(self.issuer_jwt[:]) catch {
    err => raise map_jws_error(err)
  }
  // Reconstruct from the issuer's original payload and only the disclosures
  // about to be sent. Filtering the full wallet would miss cleartext siblings.
  let visible = build_holder_credential(
    { issuer_jwt: self.issuer_jwt, disclosures, kb_jwt: None, },
    issuer_jws,
    max_depth,
  )
  {
    preview: {
      disclosed_paths: visible.disclosed_paths(),
      automatic_paths,
      processed_payload: visible.processed_payload,
    },
    issuer_jwt: self.issuer_jwt,
    sd_alg: visible.sd_alg,
    selected: disclosures,
  }
}

///|
/// Produce a Compact presentation using the selection captured by prepare.
pub fn PreparedPresentation::present(
  self : PreparedPresentation,
  key_binding? : KeyBindingRequest,
) -> String raise SdJwtError {
  assemble_presentation(
    self.issuer_jwt,
    self.sd_alg,
    self.selected,
    key_binding,
  ).to_compact()
}

///|
/// Return a presentation suitable for Compact or JWS JSON serialization.
/// Keep the returned disclosure objects independent of the private snapshot.
pub fn PreparedPresentation::present_to_presentation(
  self : PreparedPresentation,
  key_binding? : KeyBindingRequest,
) -> SdJwtPresentation raise SdJwtError {
  let selected : Array[Disclosure] = []
  for disclosure in self.selected {
    selected.push(Disclosure::parse(disclosure.encoded[:]))
  }
  assemble_presentation(self.issuer_jwt, self.sd_alg, selected, key_binding)
}

///|
/// Create a minimal-disclosure `SdJwtPresentation` (supporting both Compact and
/// Section 8 JWS JSON output) revealing only claims matching `selected_paths`
/// and their required recursive ancestors.
pub fn HolderCredential::present_to_presentation(
  self : HolderCredential,
  selected_paths : Array[String],
  key_binding? : KeyBindingRequest,
) -> SdJwtPresentation raise SdJwtError {
  let selected = self.select_disclosures(selected_paths)
  assemble_presentation(self.issuer_jwt, self.sd_alg, selected, key_binding)
}

///|
fn assemble_presentation(
  issuer_jwt : String,
  sd_alg : HashAlg,
  selected : Array[Disclosure],
  key_binding : KeyBindingRequest?,
) -> SdJwtPresentation raise SdJwtError {
  let kb_jwt : String? = match key_binding {
    None => None
    Some(kb_req) => {
      let sd_hash = compute_presentation_sd_hash(sd_alg, issuer_jwt, selected)
      let kb_payload : Map[String, Json] = {
        "iat": Json::number(kb_req.iat.to_double()),
        "aud": Json::string(kb_req.aud),
        "nonce": Json::string(kb_req.nonce),
        "sd_hash": Json::string(sd_hash),
      }
      let signed = @jws.sign_compact_jws(
        kb_payload,
        kb_req.signer,
        typ="kb+jwt",
      ) catch {
        err => raise map_jws_error(err)
      }
      Some(signed)
    }
  }
  { issuer_jwt, disclosures: selected, kb_jwt, }
}

///|
/// Create a minimal-disclosure SD-JWT (or SD-JWT+KB when `key_binding` is
/// supplied) in RFC 9901 Compact Serialization revealing only the claims
/// matching `selected_paths` and their required recursive ancestors.
pub fn HolderCredential::present(
  self : HolderCredential,
  selected_paths : Array[String],
  key_binding? : KeyBindingRequest,
) -> String raise SdJwtError {
  self.present_to_presentation(selected_paths, key_binding?).to_compact()
}
