///|
/// Cryptographic errors raised by `yiwnagmolu/moonsdjwt/crypto`.
#derive(Eq, Debug)
pub(all) suberror CryptoError {
  InvalidBase64Url(String)
  InvalidKey(String)
  InvalidSignature(String)
}

///|
pub fn CryptoError::to_string(self : CryptoError) -> String {
  @debug.to_string(self)
}

///|
pub impl Show for CryptoError with fn output(self, logger) {
  logger.write_string(self.to_string())
}

///|
pub extend CryptoError with Eq::{equal, not_equal}

///|
pub extend CryptoError with @debug.Debug::{to_repr}

///|
pub extend CryptoError with Show::{output}

///|
let b64url_alphabet : FixedArray[Byte] = [
  b'A', b'B', b'C', b'D', b'E', b'F', b'G', b'H', b'I', b'J', b'K', b'L', b'M', b'N',
  b'O', b'P', b'Q', b'R', b'S', b'T', b'U', b'V', b'W', b'X', b'Y', b'Z', b'a', b'b',
  b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j', b'k', b'l', b'm', b'n', b'o', b'p',
  b'q', b'r', b's', b't', b'u', b'v', b'w', b'x', b'y', b'z', b'0', b'1', b'2', b'3',
  b'4', b'5', b'6', b'7', b'8', b'9', b'-', b'_',
]

///|
fn b64url_val_code(c : Int32) -> Int32 {
  if c >= 'A'.to_int() && c <= 'Z'.to_int() {
    c - 'A'.to_int()
  } else if c >= 'a'.to_int() && c <= 'z'.to_int() {
    c - 'a'.to_int() + 26
  } else if c >= '0'.to_int() && c <= '9'.to_int() {
    c - '0'.to_int() + 52
  } else if c == '-'.to_int() {
    62
  } else if c == '_'.to_int() {
    63
  } else {
    -1
  }
}

///|
let b64url_decode_lut : FixedArray[Int32] = FixedArray::makei(128, fn(i) {
  b64url_val_code(i)
})

///|
/// Encode bytes using RFC 4648 Section 5 Base64url without `=` padding.
pub fn base64url_encode(data : BytesView) -> String {
  let len = data.length()
  if len == 0 {
    return ""
  }
  let out = FixedArray::make((len * 4 + 2) / 3, b'\x00')
  let mut i = 0
  let mut o = 0
  while i + 3 <= len {
    let b0 = data[i].to_int()
    let b1 = data[i + 1].to_int()
    let b2 = data[i + 2].to_int()
    let n = (b0 << 16) | (b1 << 8) | b2
    out[o] = b64url_alphabet[(n >> 18) & 0x3f]
    out[o + 1] = b64url_alphabet[(n >> 12) & 0x3f]
    out[o + 2] = b64url_alphabet[(n >> 6) & 0x3f]
    out[o + 3] = b64url_alphabet[n & 0x3f]
    i += 3
    o += 4
  }
  let rem = len - i
  if rem == 1 {
    let b0 = data[i].to_int()
    out[o] = b64url_alphabet[b0 >> 2]
    out[o + 1] = b64url_alphabet[(b0 & 0x03) << 4]
  } else if rem == 2 {
    let b0 = data[i].to_int()
    let b1 = data[i + 1].to_int()
    out[o] = b64url_alphabet[b0 >> 2]
    out[o + 1] = b64url_alphabet[((b0 & 0x03) << 4) | (b1 >> 4)]
    out[o + 2] = b64url_alphabet[(b1 & 0x0f) << 2]
  }
  String::from_iter(out.iter().map(fn(b) { b.to_int().unsafe_to_char() }))
}

///|
/// Decode strict RFC 4648 Section 5 Base64url without `=` padding.
///
/// Rejects padding, whitespace, standard base64 `+`/`/`, lengths congruent to
/// `1 (mod 4)`, and non-canonical non-zero trailing pad bits.
pub fn base64url_decode(input : StringView) -> Bytes raise CryptoError {
  if input.is_empty() {
    return b""
  }
  let out = FixedArray::make(input.length() * 3 / 4, b'\x00')
  let mut q0 = 0
  let mut q1 = 0
  let mut q2 = 0
  let mut q_idx = 0
  let mut char_count = 0
  let mut o = 0
  for ch in input {
    let c = ch.to_int()
    if c < 0 || c >= 128 {
      raise InvalidBase64Url("illegal base64url character: " + ch.to_string())
    }
    let v = b64url_decode_lut[c]
    if v < 0 {
      raise InvalidBase64Url("illegal base64url character: " + ch.to_string())
    }
    char_count += 1
    if q_idx == 0 {
      q0 = v
      q_idx = 1
    } else if q_idx == 1 {
      q1 = v
      q_idx = 2
    } else if q_idx == 2 {
      q2 = v
      q_idx = 3
    } else {
      let n = (q0 << 18) | (q1 << 12) | (q2 << 6) | v
      out[o] = ((n >> 16) & 0xff).to_byte()
      out[o + 1] = ((n >> 8) & 0xff).to_byte()
      out[o + 2] = (n & 0xff).to_byte()
      o += 3
      q_idx = 0
    }
  }
  if char_count == 0 {
    return b""
  }
  if q_idx == 1 {
    raise InvalidBase64Url("invalid base64url length (len % 4 == 1)")
  }
  if q_idx == 2 {
    if (q1 & 0x0f) != 0 {
      raise InvalidBase64Url("non-canonical trailing bits in 2-char quantum")
    }
    out[o] = ((q0 << 2) | (q1 >> 4)).to_byte()
  } else if q_idx == 3 {
    if (q2 & 0x03) != 0 {
      raise InvalidBase64Url("non-canonical trailing bits in 3-char quantum")
    }
    out[o] = ((q0 << 2) | (q1 >> 4)).to_byte()
    out[o + 1] = (((q1 & 0x0f) << 4) | (q2 >> 2)).to_byte()
  }
  Bytes::from_array(out)
}

///|
/// Constant-time byte-slice comparison to avoid timing side channels on digests
/// and MAC checks.
pub fn ct_eq(a : BytesView, b : BytesView) -> Bool {
  if a.length() != b.length() {
    return false
  }
  let mut diff = 0
  for i in 0..<a.length() {
    diff = diff | (a[i].to_int() ^ b[i].to_int())
  }
  diff == 0
}
