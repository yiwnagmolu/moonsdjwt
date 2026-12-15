///|
/// Hash algorithms supported for RFC 9901 `_sd_alg`, Disclosure digests, and
/// Key Binding `sd_hash`.
#derive(Eq, Debug)
pub(all) enum HashAlg {
  Sha256
  Sha384
  Sha512
}

///|
pub extend HashAlg with Eq::{equal, not_equal}

///|
pub extend HashAlg with @debug.Debug::{to_repr}

///|
pub fn HashAlg::to_string(self : HashAlg) -> String {
  self.name()
}

///|
pub impl Show for HashAlg with fn output(self, logger) {
  logger.write_string(self.name())
}

///|
pub extend HashAlg with Show::{output}

///|
/// Return the IANA "Named Information Hash Algorithm Registry" string name.
pub fn HashAlg::name(self : HashAlg) -> String {
  match self {
    Sha256 => "sha-256"
    Sha384 => "sha-384"
    Sha512 => "sha-512"
  }
}

///|
/// Parse a case-sensitive `_sd_alg` claim string per RFC 9901 Section 4.1.1.
pub fn HashAlg::from_name(name : String) -> HashAlg raise SdJwtError {
  match name {
    "sha-256" => Sha256
    "sha-384" => Sha384
    "sha-512" => Sha512
    _ => raise UnsupportedHashAlg(name)
  }
}

///|
/// Hash raw bytes using the selected digest algorithm.
pub fn HashAlg::hash_bytes(self : HashAlg, data : BytesView) -> Bytes {
  match self {
    Sha256 => @crypto.sha256(data)
    Sha384 => @crypto.sha384(data)
    Sha512 => @crypto.sha512(data)
  }
}

///|
/// Compute the base64url-encoded digest over US-ASCII bytes (RFC 9901 §4.2.3 &
/// §4.3.1).
pub fn HashAlg::hash_ascii_b64url(self : HashAlg, ascii : StringView) -> String {
  let bytes = @utf8.encode(ascii)
  let digest = self.hash_bytes(bytes[:])
  @crypto.base64url_encode(digest[:])
}

///|
/// Convert a `JwsError` from `yiwnagmolu/moonsdjwt/jws` into `SdJwtError`.
fn map_jws_error(err : @jws.JwsError) -> SdJwtError {
  match err {
    @jws.AlgorithmNoneForbidden => AlgorithmNoneForbidden
    @jws.UnsupportedAlg(s) | @jws.KeyTypeMismatch(s) => UnsupportedJwsAlg(s)
    @jws.SignatureInvalid(s) => SignatureInvalid(s)
    @jws.InvalidJwk(s) => InvalidJwk(s)
    @jws.InvalidBase64Url(s) => InvalidBase64Url(s)
    @jws.InvalidJson(s) => InvalidJson(s)
    @jws.MalformedJws(s) => MalformedCompact(s)
  }
}

///|
/// Compute the RFC 9901 Section 4.3.1 `sd_hash` over:
/// `<Issuer-signed JWT>~<Disclosure 1>~...~<Disclosure N>~`
pub fn compute_presentation_sd_hash(
  alg : HashAlg,
  issuer_jwt : String,
  disclosures : Array[Disclosure],
) -> String {
  let mut total_len = issuer_jwt.length() + 1
  for d in disclosures {
    total_len += d.encoded.length() + 1
  }
  let buf = FixedArray::make(total_len, b'~')
  let mut pos = 0
  for i in 0..<issuer_jwt.length() {
    buf[pos + i] = issuer_jwt[i].to_byte()
  }
  pos += issuer_jwt.length() + 1
  for d in disclosures {
    let enc = d.encoded
    for i in 0..<enc.length() {
      buf[pos + i] = enc[i].to_byte()
    }
    pos += enc.length() + 1
  }
  let digest = alg.hash_bytes(Bytes::from_array(buf)[:])
  @crypto.base64url_encode(digest[:])
}
