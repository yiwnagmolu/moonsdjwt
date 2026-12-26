///|
/// Errors raised during SD-JWT issuance, parsing, presentation, verification,
/// or security auditing per IETF RFC 9901.
#derive(Eq, Debug)
pub(all) suberror SdJwtError {
  MalformedCompact(String)
  InvalidBase64Url(String)
  InvalidJson(String)
  UnsupportedHashAlg(String)
  NestedSdAlg
  AlgorithmNoneForbidden
  UnsupportedJwsAlg(String)
  SignatureInvalid(String)
  InvalidJwk(String)
  InvalidDisclosureFormat(String)
  ReservedClaimName(String)
  DuplicateClaimName(String)
  DuplicateDigest(String)
  UnreferencedDisclosure(String)
  InvalidDotsObject(String)
  InvalidSdArray(String)
  MaxDepthExceeded(Int32)
  InvalidVerificationPolicy(String)
  KeyBindingRequired
  UnexpectedKeyBinding
  MissingHolderKey
  InvalidKbHeaderTyp(String)
  InvalidKbClaim(String)
  SdHashMismatch
  TokenExpired(String)
  TokenNotYetValid(String)
  MissingRequiredClaim(String)
  InvalidJwsJsonSerialization(String)
  InvalidClaimPath(String)
}

///|
pub fn SdJwtError::to_string(self : SdJwtError) -> String {
  @debug.to_string(self)
}

///|
pub impl Show for SdJwtError with fn output(self, logger) {
  logger.write_string(self.to_string())
}

///|
pub extend SdJwtError with Eq::{equal, not_equal}

///|
pub extend SdJwtError with @debug.Debug::{to_repr}

///|
pub extend SdJwtError with Show::{output}
