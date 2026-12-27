///|
/// Salt generation strategy for `issue_sd_jwt`.
pub(all) enum SaltSource {
  /// Cryptographically random 128-bit salts via `@env.rand(16)` (with
  /// counter-mixed SHA-256 fallback if host lacks `@env.rand`).
  Random
  /// Deterministic SHA-256 counter-derived 128-bit salts from a test seed.
  Seeded(String)
  /// Explicit list of pre-supplied salts consumed in order.
  Deterministic(Array[String])
}

///|
priv struct SaltGen {
  source : SaltSource
  mut index : Int32
  entropy_fn : () -> String
  mut cached_tag : String?
}

///|
fn SaltGen::new(source : SaltSource, entropy_fn : () -> String) -> SaltGen {
  { source, index: 0, entropy_fn, cached_tag: None, }
}

///|
fn SaltGen::tag(self : SaltGen) -> String {
  match self.cached_tag {
    Some(t) => t
    None => {
      let t = (self.entropy_fn)()
      self.cached_tag = Some(t)
      t
    }
  }
}

///|
fn SaltGen::next_salt(self : SaltGen) -> String raise SdJwtError {
  let idx = self.index
  self.index += 1
  match self.source {
    Random =>
      match @env.rand(16) {
        Some(bytes) => @crypto.base64url_encode(bytes[:])
        None => {
          let seed_str = @env.now().to_string() +
            ":" +
            idx.to_string() +
            ":" +
            self.tag()
          let digest = @crypto.sha256(@utf8.encode(seed_str[:])[:])
          @crypto.base64url_encode(digest[0:16])
        }
      }
    Seeded(seed) => {
      let msg = seed + ":salt:" + idx.to_string()
      let digest = @crypto.sha256(@utf8.encode(msg[:])[:])
      @crypto.base64url_encode(digest[0:16])
    }
    Deterministic(list) =>
      if idx < list.length() {
        list[idx]
      } else {
        raise InvalidDisclosureFormat(
          "deterministic salt list exhausted at index " + idx.to_string(),
        )
      }
  }
}

///|
fn SaltGen::next_decoy(self : SaltGen, hash_alg : HashAlg) -> String {
  let idx = self.index
  self.index += 1
  let raw = match self.source {
    Random =>
      match @env.rand(16) {
        Some(bytes) => bytes
        None => {
          let seed_str = "decoy:" +
            @env.now().to_string() +
            ":" +
            idx.to_string() +
            ":" +
            self.tag()
          @crypto.sha256(@utf8.encode(seed_str[:])[:])
        }
      }
    Seeded(seed) => {
      let msg = seed + ":decoy:" + idx.to_string()
      @crypto.sha256(@utf8.encode(msg[:])[:])
    }
    Deterministic(list) =>
      if idx < list.length() {
        @utf8.encode(list[idx][:])
      } else {
        @crypto.sha256(@utf8.encode(("decoy:" + idx.to_string())[:])[:])
      }
  }
  let dig = hash_alg.hash_bytes(raw[:])
  @crypto.base64url_encode(dig[:])
}

///|
/// Declarative schema describing which object properties, nested sub-objects,
/// array elements, recursive structures, and decoy digests an Issuer conceals.
pub(all) struct ClaimFrame {
  conceal : Map[String, Bool]
  nested_objects : Map[String, ClaimFrame]
  array_all : Map[String, Bool]
  array_indices : Map[String, Array[Int32]]
  array_elements : Map[String, Map[Int32, ClaimFrame]]
  decoys : Int32
  array_decoys : Map[String, Int32]
}

///|
/// Create an empty `ClaimFrame` (all claims disclosed in clear by default).
pub fn ClaimFrame::new(decoys~ : Int32 = 0) -> ClaimFrame {
  {
    conceal: Map([]),
    nested_objects: Map([]),
    array_all: Map([]),
    array_indices: Map([]),
    array_elements: Map([]),
    decoys,
    array_decoys: Map([]),
  }
}

///|
/// Mark an object property as selectively disclosable.
pub fn ClaimFrame::conceal_field(
  self : ClaimFrame,
  name : String,
) -> ClaimFrame {
  self.conceal[name] = true
  self
}

///|
/// Attach nested disclosure rules for sub-object `name`.
pub fn ClaimFrame::with_nested(
  self : ClaimFrame,
  name : String,
  child : ClaimFrame,
) -> ClaimFrame {
  self.nested_objects[name] = child
  self
}

///|
/// Mark all elements of array property `name` as selectively disclosable.
pub fn ClaimFrame::conceal_array_all(
  self : ClaimFrame,
  name : String,
  decoys~ : Int32 = 0,
) -> ClaimFrame {
  self.array_all[name] = true
  if decoys > 0 {
    self.array_decoys[name] = decoys
  }
  self
}

///|
/// Mark specific element indices of array property `name` as selectively
/// disclosable.
pub fn ClaimFrame::conceal_array_indices(
  self : ClaimFrame,
  name : String,
  indices : Array[Int32],
  decoys~ : Int32 = 0,
) -> ClaimFrame {
  self.array_indices[name] = indices
  if decoys > 0 {
    self.array_decoys[name] = decoys
  }
  self
}

///|
priv enum PathSegment {
  Prop(String)
  ArrAll(String)
  ArrIdx(String, Int32)
}

///|
fn parse_int_digits(s : StringView) -> Int32? {
  if s.is_empty() {
    return None
  }
  let mut acc = 0
  for ch in s {
    let c = ch.to_int()
    if c < '0'.to_int() || c > '9'.to_int() {
      return None
    }
    let digit = c - '0'.to_int()
    if acc > (2147483647 - digit) / 10 {
      return None
    }
    acc = acc * 10 + digit
  }
  Some(acc)
}

///|
fn parse_claim_path(path : StringView) -> Array[PathSegment] raise SdJwtError {
  if path.is_empty() {
    raise InvalidClaimPath("claim path must not be empty")
  }
  let parts : Array[StringView] = path.split(".").collect()
  let out : Array[PathSegment] = []
  for pos, part in parts {
    if part.is_empty() {
      raise InvalidClaimPath("empty segment in claim path: " + path.to_owned())
    }
    match part.find("[") {
      None => out.push(Prop(part.to_owned()))
      Some(open_idx) => {
        if !part.has_suffix("]") || open_idx == 0 {
          raise InvalidClaimPath(
            "malformed array segment in path: " + path.to_owned(),
          )
        }
        let field = part.clamped_view(start=0, end=open_idx).to_owned()
        let inner = part.clamped_view(start=open_idx + 1, end=part.length() - 1)
        if inner == "*" {
          if pos + 1 != parts.length() {
            raise InvalidClaimPath(
              "use explicit indices for nested array fields: " + path.to_owned(),
            )
          }
          out.push(ArrAll(field))
        } else {
          match parse_int_digits(inner) {
            Some(idx) => out.push(ArrIdx(field, idx))
            None =>
              raise InvalidClaimPath(
                "invalid array index in path: " + path.to_owned(),
              )
          }
        }
      }
    }
  }
  out
}

///|
fn get_or_create_nested(frame : ClaimFrame, key : String) -> ClaimFrame {
  match frame.nested_objects.get(key) {
    Some(child) => child
    None => {
      let child = ClaimFrame::new()
      frame.nested_objects[key] = child
      child
    }
  }
}

///|
fn get_or_create_array_elem(
  frame : ClaimFrame,
  field : String,
  idx : Int32,
) -> ClaimFrame {
  let elem_map = match frame.array_elements.get(field) {
    Some(m) => m
    None => {
      let m : Map[Int32, ClaimFrame] = Map([])
      frame.array_elements[field] = m
      m
    }
  }
  match elem_map.get(idx) {
    Some(f) => f
    None => {
      let f = ClaimFrame::new()
      elem_map[idx] = f
      f
    }
  }
}

///|
fn insert_path_segments(
  frame : ClaimFrame,
  segs : Array[PathSegment],
  pos : Int32,
) -> Unit {
  if pos >= segs.length() {
    return
  }
  let is_last = pos == segs.length() - 1
  match segs[pos] {
    Prop(name) =>
      if is_last {
        frame.conceal[name] = true
      } else {
        let child = get_or_create_nested(frame, name)
        insert_path_segments(child, segs, pos + 1)
      }
    ArrAll(field) => frame.array_all[field] = true
    ArrIdx(field, idx) =>
      if is_last {
        let list = match frame.array_indices.get(field) {
          Some(arr) => arr
          None => {
            let arr : Array[Int32] = []
            frame.array_indices[field] = arr
            arr
          }
        }
        if !list.contains(idx) {
          list.push(idx)
        }
      } else {
        let child = get_or_create_array_elem(frame, field, idx)
        insert_path_segments(child, segs, pos + 1)
      }
  }
}

///|
/// Build a `ClaimFrame` from ergonomic dot/bracket paths, supporting:
/// - flat & structured: `"given_name"`, `"address.street_address"`
/// - recursive: `["address", "address.street_address"]`
/// - array elements: `"nationalities[1]"`, `"nationalities[*]"`, `"items[0].secret"`
/// This builds a reusable template without checking for missing claims.
/// Use from_claims to check all paths against a specific payload.
pub fn ClaimFrame::from_paths(
  paths : Array[String],
  decoys~ : Int32 = 0,
) -> ClaimFrame raise SdJwtError {
  let root = ClaimFrame::new(decoys~)
  for p in paths {
    let segs = parse_claim_path(p[:])
    insert_path_segments(root, segs, 0)
  }
  root
}

///|
/// Check each disclosure path against the supplied claims and build its frame.
/// Null is a present value. A terminal [*] requires an array, possibly empty.
/// Revalidate if the payload changes before issuance.
pub fn ClaimFrame::from_claims(
  claims : Map[String, Json],
  paths : Array[String],
  decoys~ : Int32 = 0,
) -> ClaimFrame raise SdJwtError {
  let root = ClaimFrame::new(decoys~)
  for path in paths {
    let segments = parse_claim_path(path[:])
    for segment in segments {
      let name = match segment {
        Prop(key) | ArrIdx(key, _) | ArrAll(key) => key
      }
      if name == "_sd" ||
        name == "_sd_alg" ||
        name == "..." ||
        name.contains("*") ||
        name.contains("]") {
        raise InvalidClaimPath("invalid disclosure path: " + path)
      }
    }
    if lookup_claim(claims, segments) is None {
      raise InvalidClaimPath("no matching claim for disclosure path: " + path)
    }
    insert_path_segments(root, segments, 0)
  }
  root
}

///|
// Walk concrete paths without treating JSON null as an absent property.
// The parser only permits ArrAll in the last position.
fn lookup_claim(
  claims : Map[String, Json],
  segments : Array[PathSegment],
) -> Json? {
  let mut current = Json::object(claims)
  for segment in segments {
    guard current is Object(obj) else { return None }
    match segment {
      Prop(key) => {
        guard obj.get(key) is Some(value) else { return None }
        current = value
      }
      ArrIdx(key, idx) => {
        guard obj.get(key) is Some(Array(items)) && idx < items.length() else {
          return None
        }
        current = items[idx]
      }
      ArrAll(key) => {
        guard obj.get(key) is Some(Array(items)) else { return None }
        current = Json::array(items)
      }
    }
  }
  Some(current)
}

///|
/// Result of issuing an SD-JWT credential.
pub struct IssuedSdJwt {
  issuer_jwt : String
  disclosures : Array[Disclosure]
  compact : String
  sd_alg : HashAlg
}

///|
/// Convert `IssuedSdJwt` into an `SdJwtPresentation` (no Key Binding JWT).
pub fn IssuedSdJwt::to_presentation(self : IssuedSdJwt) -> SdJwtPresentation {
  { issuer_jwt: self.issuer_jwt, disclosures: self.disclosures, kb_jwt: None, }
}

///|
fn transform_object(
  obj : Map[String, Json],
  frame : ClaimFrame,
  hash_alg : HashAlg,
  salts : SaltGen,
  disclosures : Array[Disclosure],
  is_root~ : Bool,
) -> Map[String, Json] raise SdJwtError {
  let out : Map[String, Json] = Map([])
  let sd_digests : Array[String] = []
  for k, v in obj {
    if k == "_sd" || k == "..." {
      raise ReservedClaimName(k)
    }
    if k == "_sd_alg" {
      if is_root {
        continue
      } else {
        raise NestedSdAlg
      }
    }
    let transformed_val = transform_field_value(
      k, v, frame, hash_alg, salts, disclosures,
    )
    if frame.conceal.get(k) == Some(true) {
      let salt = salts.next_salt()
      let disc = Disclosure::new_property(salt~, name=k, value=transformed_val)
      disclosures.push(disc)
      sd_digests.push(disc.digest(hash_alg))
    } else {
      out[k] = transformed_val
    }
  }
  for _d in 0..<frame.decoys {
    sd_digests.push(salts.next_decoy(hash_alg))
  }
  if !sd_digests.is_empty() {
    // Sort lexicographically to hide original claim order per RFC 9901 §4.2.4.1
    sd_digests.sort()
    out["_sd"] = Json::array(sd_digests.map(Json::string))
  }
  out
}

///|
fn transform_field_value(
  field : String,
  val : Json,
  parent_frame : ClaimFrame,
  hash_alg : HashAlg,
  salts : SaltGen,
  disclosures : Array[Disclosure],
) -> Json raise SdJwtError {
  match val {
    Object(child_map) =>
      match parent_frame.nested_objects.get(field) {
        Some(child_frame) =>
          Json::object(
            transform_object(
              child_map,
              child_frame,
              hash_alg,
              salts,
              disclosures,
              is_root=false,
            ),
          )
        None => {
          ensure_no_reserved_nested(val)
          val
        }
      }
    Array(items) => {
      let conceal_all = parent_frame.array_all.get(field) == Some(true)
      let indices = parent_frame.array_indices.get(field)
      let elem_frames = parent_frame.array_elements.get(field)
      let extra_decoys = parent_frame.array_decoys.get(field).unwrap_or(0)
      if !conceal_all &&
        indices is None &&
        elem_frames is None &&
        extra_decoys == 0 {
        ensure_no_reserved_nested(val)
        return val
      }
      let out_arr : Array[Json] = []
      for i, item in items {
        let transformed_item = match elem_frames {
          Some(ef_map) =>
            match ef_map.get(i) {
              Some(ef) =>
                match item {
                  Object(m) =>
                    Json::object(
                      transform_object(
                        m,
                        ef,
                        hash_alg,
                        salts,
                        disclosures,
                        is_root=false,
                      ),
                    )
                  _ => {
                    ensure_no_reserved_nested(item)
                    item
                  }
                }
              None => {
                ensure_no_reserved_nested(item)
                item
              }
            }
          None => {
            ensure_no_reserved_nested(item)
            item
          }
        }
        let conceal_this = conceal_all ||
          (match indices {
            Some(idxs) => idxs.contains(i)
            None => false
          })
        if conceal_this {
          let salt = salts.next_salt()
          let disc = Disclosure::new_element(salt~, value=transformed_item)
          disclosures.push(disc)
          out_arr.push(
            Json::object({ "...": Json::string(disc.digest(hash_alg)) }),
          )
        } else {
          out_arr.push(transformed_item)
        }
      }
      for _d in 0..<extra_decoys {
        out_arr.push(
          Json::object({ "...": Json::string(salts.next_decoy(hash_alg)) }),
        )
      }
      Json::array(out_arr)
    }
    _ => val
  }
}

///|
fn ensure_no_reserved_nested(val : Json) -> Unit raise SdJwtError {
  match val {
    Object(m) => {
      if m.contains("_sd_alg") {
        raise NestedSdAlg
      }
      if m.contains("_sd") {
        raise ReservedClaimName("_sd")
      }
      if m.contains("...") {
        raise ReservedClaimName("...")
      }
      for _k, v in m {
        ensure_no_reserved_nested(v)
      }
    }
    Array(arr) =>
      for item in arr {
        ensure_no_reserved_nested(item)
      }
    _ => ()
  }
}

///|
/// Issue an RFC 9901 SD-JWT given plaintext `claims`, disclosure schema `frame`,
/// and Issuer `signer`.
pub fn issue_sd_jwt(
  claims : Map[String, Json],
  frame : ClaimFrame,
  signer : &@jws.Signer,
  hash_alg~ : HashAlg = HashAlg::Sha256,
  emit_sd_alg~ : Bool = true,
  holder_jwk? : @jws.PublicJwk,
  typ? : String,
  salt_source~ : SaltSource = SaltSource::Random,
) -> IssuedSdJwt raise SdJwtError {
  let working : Map[String, Json] = Map([])
  for k, v in claims {
    working[k] = v
  }
  match holder_jwk {
    Some(pub_jwk) =>
      if !working.contains("cnf") {
        working["cnf"] = Json::object({ "jwk": pub_jwk.to_json() })
      }
    None => ()
  }
  let salts = SaltGen::new(salt_source, fn() {
    Json::object(working).stringify()
  })
  let disclosures : Array[Disclosure] = []
  let payload = transform_object(
    working,
    frame,
    hash_alg,
    salts,
    disclosures,
    is_root=true,
  )
  if emit_sd_alg || hash_alg != Sha256 {
    payload["_sd_alg"] = Json::string(hash_alg.name())
  }
  let issuer_jwt = @jws.sign_compact_jws(payload, signer, typ?) catch {
    err => raise map_jws_error(err)
  }
  let pres : SdJwtPresentation = { issuer_jwt, disclosures, kb_jwt: None, }
  { issuer_jwt, disclosures, compact: pres.to_compact(), sd_alg: hash_alg, }
}
