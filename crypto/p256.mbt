///|
fn mod_pos(x : @bigint.BigInt, m : @bigint.BigInt) -> @bigint.BigInt {
  let r = x % m
  if r.compare_int(0) < 0 {
    r + m
  } else {
    r
  }
}

///|
fn mod_inv(a : @bigint.BigInt, prime : @bigint.BigInt) -> @bigint.BigInt {
  mod_pos(a, prime).pow(prime - 2N, modulus=prime)
}

///|
fn bigint_from_be(b : BytesView) -> @bigint.BigInt {
  let mut acc = 0N
  let len = b.length()
  let mut i = 0
  while i + 8 <= len {
    let w = (b[i].to_uint64() << 56) |
      (b[i + 1].to_uint64() << 48) |
      (b[i + 2].to_uint64() << 40) |
      (b[i + 3].to_uint64() << 32) |
      (b[i + 4].to_uint64() << 24) |
      (b[i + 5].to_uint64() << 16) |
      (b[i + 6].to_uint64() << 8) |
      b[i + 7].to_uint64()
    acc = (acc << 64) | @bigint.BigInt::from_uint64(w)
    i += 8
  }
  while i < len {
    acc = (acc << 8) | @bigint.BigInt::from_int(b[i].to_int())
    i += 1
  }
  acc
}

///|
fn bigint_to_be(v : @bigint.BigInt, len : Int32) -> Bytes {
  let out = FixedArray::make(len, b'\x00')
  for i in 0..<len {
    let shift = (len - 1 - i) * 8
    out[i] = ((v >> shift) & 0xffN).to_int().to_byte()
  }
  Bytes::from_array(out)
}

///|
fn bigint_from_le(b : BytesView) -> @bigint.BigInt {
  let mut acc = 0N
  let mut i = b.length()
  while i >= 8 {
    let base = i - 8
    let w = (b[base + 7].to_uint64() << 56) |
      (b[base + 6].to_uint64() << 48) |
      (b[base + 5].to_uint64() << 40) |
      (b[base + 4].to_uint64() << 32) |
      (b[base + 3].to_uint64() << 24) |
      (b[base + 2].to_uint64() << 16) |
      (b[base + 1].to_uint64() << 8) |
      b[base].to_uint64()
    acc = (acc << 64) | @bigint.BigInt::from_uint64(w)
    i = base
  }
  i -= 1
  while i >= 0 {
    acc = (acc << 8) | @bigint.BigInt::from_int(b[i].to_int())
    i -= 1
  }
  acc
}

///|
fn bigint_to_le(v : @bigint.BigInt, len : Int32) -> Bytes {
  let out = FixedArray::make(len, b'\x00')
  for i in 0..<len {
    let shift = i * 8
    out[i] = ((v >> shift) & 0xffN).to_int().to_byte()
  }
  Bytes::from_array(out)
}

///|
let p256_p : @bigint.BigInt = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffN

///|
let p256_b : @bigint.BigInt = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bN

///|
let p256_n : @bigint.BigInt = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551N

///|
let p256_gx : @bigint.BigInt = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296N

///|
let p256_gy : @bigint.BigInt = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5N

///|
priv struct P256Point {
  x : @bigint.BigInt
  y : @bigint.BigInt
  z : @bigint.BigInt
}

///|
fn p256_infinity() -> P256Point {
  { x: 1N, y: 1N, z: 0N, }
}

///|
fn p256_is_infinity(p : P256Point) -> Bool {
  p.z.is_zero()
}

///|
fn p256_double(pt : P256Point) -> P256Point {
  if pt.z.is_zero() || pt.y.is_zero() {
    return p256_infinity()
  }
  let p = p256_p
  let delta = pt.z * pt.z % p
  let gamma = pt.y * pt.y % p
  let beta = pt.x * gamma % p
  let alpha = mod_pos(
    3N * mod_pos(pt.x - delta, p) * mod_pos(pt.x + delta, p),
    p,
  )
  let x3 = mod_pos(alpha * alpha - 8N * beta, p)
  let z3 = mod_pos((pt.y + pt.z) * (pt.y + pt.z) - gamma - delta, p)
  let y3 = mod_pos(
    alpha * mod_pos(4N * beta - x3, p) - 8N * (gamma * gamma % p),
    p,
  )
  { x: x3, y: y3, z: z3, }
}

///|
fn p256_add(p1 : P256Point, p2 : P256Point) -> P256Point {
  if p256_is_infinity(p1) {
    return p2
  }
  if p256_is_infinity(p2) {
    return p1
  }
  let p = p256_p
  let z1z1 = p1.z * p1.z % p
  // Mixed Jacobian-affine addition fast path when p2.z == 1N.
  if p2.z == 1N {
    let u1 = p1.x
    let u2 = p2.x * z1z1 % p
    let s1 = p1.y
    let s2 = p2.y * p1.z % p * z1z1 % p
    if u1 == u2 {
      if s1 == s2 {
        return p256_double(p1)
      } else {
        return p256_infinity()
      }
    }
    let h = mod_pos(u2 - u1, p)
    let two_h = 2N * h % p
    let i = two_h * two_h % p
    let j = h * i % p
    let r = 2N * mod_pos(s2 - s1, p) % p
    let v = u1 * i % p
    let x3 = mod_pos(r * r - j - 2N * v, p)
    let y3 = mod_pos(r * mod_pos(v - x3, p) - 2N * (s1 * j % p), p)
    let z3 = p1.z * two_h % p
    return { x: x3, y: y3, z: z3, }
  }
  let z2z2 = p2.z * p2.z % p
  let u1 = p1.x * z2z2 % p
  let u2 = p2.x * z1z1 % p
  let s1 = p1.y * p2.z % p * z2z2 % p
  let s2 = p2.y * p1.z % p * z1z1 % p
  if u1 == u2 {
    if s1 == s2 {
      return p256_double(p1)
    } else {
      return p256_infinity()
    }
  }
  let h = mod_pos(u2 - u1, p)
  let two_h = 2N * h % p
  let i = two_h * two_h % p
  let j = h * i % p
  let r = 2N * mod_pos(s2 - s1, p) % p
  let v = u1 * i % p
  let x3 = mod_pos(r * r - j - 2N * v, p)
  let y3 = mod_pos(r * mod_pos(v - x3, p) - 2N * (s1 * j % p), p)
  let z3 = mod_pos((p1.z + p2.z) * (p1.z + p2.z) - z1z1 - z2z2, p) * h % p
  { x: x3, y: y3, z: z3, }
}

///|
fn p256_scalar_mul(pt : P256Point, k : @bigint.BigInt) -> P256Point {
  if k <= 0N {
    return p256_infinity()
  }
  let mut res = p256_infinity()
  let mut i = k.bit_length() - 1
  while i >= 0 {
    res = p256_double(res)
    if !((k >> i) & 1N).is_zero() {
      res = p256_add(res, pt)
    }
    i -= 1
  }
  res
}

///|
fn p256_shamir_mul(
  p1 : P256Point,
  u1 : @bigint.BigInt,
  p2 : P256Point,
  u2 : @bigint.BigInt,
) -> P256Point {
  let p12 = p256_add(p1, p2)
  let b1_len = u1.bit_length()
  let b2_len = u2.bit_length()
  let mut i = (if b1_len > b2_len { b1_len } else { b2_len }) - 1
  let mut res = p256_infinity()
  while i >= 0 {
    res = p256_double(res)
    let bit1 = !((u1 >> i) & 1N).is_zero()
    let bit2 = !((u2 >> i) & 1N).is_zero()
    if bit1 && bit2 {
      res = p256_add(res, p12)
    } else if bit1 {
      res = p256_add(res, p1)
    } else if bit2 {
      res = p256_add(res, p2)
    }
    i -= 1
  }
  res
}

///|
fn p256_to_affine(pt : P256Point) -> (@bigint.BigInt, @bigint.BigInt)? {
  if p256_is_infinity(pt) {
    return None
  }
  let p = p256_p
  let zinv = mod_inv(pt.z, p)
  let zinv2 = zinv * zinv % p
  let zinv3 = zinv2 * zinv % p
  Some((pt.x * zinv2 % p, pt.y * zinv3 % p))
}

///|
/// Validate whether `(x, y)` (32-byte big-endian coordinates) lies on NIST P-256.
pub fn p256_is_valid_public(x : BytesView, y : BytesView) -> Bool {
  if x.length() != 32 || y.length() != 32 {
    return false
  }
  let px = bigint_from_be(x)
  let py = bigint_from_be(y)
  if px.compare_int(0) < 0 ||
    px >= p256_p ||
    py.compare_int(0) < 0 ||
    py >= p256_p {
    return false
  }
  let lhs = py * py % p256_p
  let rhs = mod_pos(px * px % p256_p * px - 3N * px + p256_b, p256_p)
  lhs == rhs
}

///|
/// Derive the 32-byte `(x, y)` public coordinates from a 32-byte NIST P-256
/// private scalar `d`.
pub fn p256_public_from_private(
  d : BytesView,
) -> (Bytes, Bytes) raise CryptoError {
  if d.length() != 32 {
    raise InvalidKey("P-256 private key scalar must be 32 bytes")
  }
  let d_int = bigint_from_be(d)
  if d_int.compare_int(1) < 0 || d_int >= p256_n {
    raise InvalidKey("P-256 private key scalar out of range [1, n-1]")
  }
  let g : P256Point = { x: p256_gx, y: p256_gy, z: 1N, }
  match p256_to_affine(p256_scalar_mul(g, d_int)) {
    Some((qx, qy)) => (bigint_to_be(qx, 32), bigint_to_be(qy, 32))
    None => raise InvalidKey("derived point at infinity")
  }
}

///|
fn concat_bytes(parts : Array[BytesView]) -> Bytes {
  let mut total = 0
  for part in parts {
    total += part.length()
  }
  let out = FixedArray::make(total, b'\x00')
  let mut pos = 0
  for part in parts {
    for i in 0..<part.length() {
      out[pos + i] = part[i]
    }
    pos += part.length()
  }
  Bytes::from_array(out)
}

///|
/// Sign `message` with NIST P-256 (`ES256`) using deterministic RFC 6979 nonces.
/// Returns the 64-byte raw `R || S` signature (IEEE P1363 format per RFC 7515).
pub fn es256_sign(
  d : BytesView,
  message : BytesView,
) -> Bytes raise CryptoError {
  if d.length() != 32 {
    raise InvalidKey("P-256 private key scalar must be 32 bytes")
  }
  let d_int = bigint_from_be(d)
  if d_int.compare_int(1) < 0 || d_int >= p256_n {
    raise InvalidKey("P-256 private key scalar out of range [1, n-1]")
  }
  let h1 = sha256(message)
  let z = bigint_from_be(h1[:])
  let h1_mod = z % p256_n
  let h1_octets = bigint_to_be(h1_mod, 32)
  let mut v = Bytes::make(32, b'\x01')
  let mut k = Bytes::make(32, b'\x00')
  let sep0 = b"\x00"
  let sep1 = b"\x01"
  k = hmac_sha256(
    key=k[:],
    data=concat_bytes([v[:], sep0[:], d, h1_octets[:]])[:],
  )
  v = hmac_sha256(key=k[:], data=v[:])
  k = hmac_sha256(
    key=k[:],
    data=concat_bytes([v[:], sep1[:], d, h1_octets[:]])[:],
  )
  v = hmac_sha256(key=k[:], data=v[:])
  let g : P256Point = { x: p256_gx, y: p256_gy, z: 1N, }
  for _attempt in 0..<128 {
    v = hmac_sha256(key=k[:], data=v[:])
    let cand_k = bigint_from_be(v[:])
    if cand_k.compare_int(1) >= 0 && cand_k < p256_n {
      match p256_to_affine(p256_scalar_mul(g, cand_k)) {
        Some((rx, _ry)) => {
          let r = rx % p256_n
          if !r.is_zero() {
            let k_inv = mod_inv(cand_k, p256_n)
            let s = mod_pos(k_inv * mod_pos(z + r * d_int, p256_n), p256_n)
            if !s.is_zero() {
              return concat_bytes([
                bigint_to_be(r, 32)[:],
                bigint_to_be(s, 32)[:],
              ])
            }
          }
        }
        None => ()
      }
    }
    k = hmac_sha256(key=k[:], data=concat_bytes([v[:], sep0[:]])[:])
    v = hmac_sha256(key=k[:], data=v[:])
  }
  raise InvalidSignature("RFC 6979 nonce search exhausted")
}

///|
/// Verify a 64-byte IEEE P1363 `ES256` signature against NIST P-256 public key
/// `(x, y)` over `message` (signing input ASCII bytes).
pub fn es256_verify(
  x : BytesView,
  y : BytesView,
  message : BytesView,
  sig : BytesView,
) -> Bool {
  if sig.length() != 64 || !p256_is_valid_public(x, y) {
    return false
  }
  let r = bigint_from_be(sig[0:32])
  let s = bigint_from_be(sig[32:64])
  if r.compare_int(1) < 0 || r >= p256_n || s.compare_int(1) < 0 || s >= p256_n {
    return false
  }
  let z = bigint_from_be(sha256(message)[:])
  let w = mod_inv(s, p256_n)
  let u1 = z * w % p256_n
  let u2 = r * w % p256_n
  let g : P256Point = { x: p256_gx, y: p256_gy, z: 1N, }
  let q : P256Point = { x: bigint_from_be(x), y: bigint_from_be(y), z: 1N, }
  let pt = p256_shamir_mul(g, u1, q, u2)
  match p256_to_affine(pt) {
    Some((rx, _ry)) => rx % p256_n == r
    None => false
  }
}
