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
  mod_pos(a, prime).pow(prime - @bigint.BigInt::from_int(2), modulus=prime)
}

///|
fn bigint_from_be(b : BytesView) -> @bigint.BigInt {
  let mut acc = @bigint.BigInt::from_int(0)
  for i in 0..<b.length() {
    acc = (acc << 8) | @bigint.BigInt::from_int(b[i].to_int())
  }
  acc
}

///|
fn bigint_to_be(v : @bigint.BigInt, len : Int32) -> Bytes {
  let mask = @bigint.BigInt::from_int(0xff)
  let buf = @buffer.Buffer(size_hint=len)
  for i in 0..<len {
    let shift = (len - 1 - i) * 8
    buf.write_byte(((v >> shift) & mask).to_int().to_byte())
  }
  buf.to_bytes()
}

///|
fn bigint_from_le(b : BytesView) -> @bigint.BigInt {
  let mut acc = @bigint.BigInt::from_int(0)
  let mut i = b.length() - 1
  while i >= 0 {
    acc = (acc << 8) | @bigint.BigInt::from_int(b[i].to_int())
    i -= 1
  }
  acc
}

///|
fn bigint_to_le(v : @bigint.BigInt, len : Int32) -> Bytes {
  let mask = @bigint.BigInt::from_int(0xff)
  let buf = @buffer.Buffer(size_hint=len)
  for i in 0..<len {
    let shift = i * 8
    buf.write_byte(((v >> shift) & mask).to_int().to_byte())
  }
  buf.to_bytes()
}

///|
let p256_p : @bigint.BigInt = @bigint.BigInt::from_string(
  "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
  radix=16,
)

///|
let p256_b : @bigint.BigInt = @bigint.BigInt::from_string(
  "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
  radix=16,
)

///|
let p256_n : @bigint.BigInt = @bigint.BigInt::from_string(
  "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
  radix=16,
)

///|
let p256_gx : @bigint.BigInt = @bigint.BigInt::from_string(
  "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
  radix=16,
)

///|
let p256_gy : @bigint.BigInt = @bigint.BigInt::from_string(
  "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
  radix=16,
)

///|
priv struct P256Point {
  x : @bigint.BigInt
  y : @bigint.BigInt
  z : @bigint.BigInt
}

///|
fn p256_infinity() -> P256Point {
  let z = @bigint.BigInt::from_int(0)
  let one = @bigint.BigInt::from_int(1)
  { x: one, y: one, z, }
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
  let two = @bigint.BigInt::from_int(2)
  let three = @bigint.BigInt::from_int(3)
  let four = @bigint.BigInt::from_int(4)
  let eight = @bigint.BigInt::from_int(8)
  let delta = pt.z * pt.z % p
  let gamma = pt.y * pt.y % p
  let beta = pt.x * gamma % p
  let alpha = mod_pos(
    three * mod_pos(pt.x - delta, p) * mod_pos(pt.x + delta, p),
    p,
  )
  let x3 = mod_pos(alpha * alpha - eight * beta, p)
  let z3 = mod_pos((pt.y + pt.z) * (pt.y + pt.z) - gamma - delta, p)
  let y3 = mod_pos(
    alpha * mod_pos(four * beta - x3, p) - eight * (gamma * gamma % p),
    p,
  )
  ignore(two)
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
  let two = @bigint.BigInt::from_int(2)
  let h = mod_pos(u2 - u1, p)
  let two_h = two * h % p
  let i = two_h * two_h % p
  let j = h * i % p
  let r = two * mod_pos(s2 - s1, p) % p
  let v = u1 * i % p
  let x3 = mod_pos(r * r - j - two * v, p)
  let y3 = mod_pos(r * mod_pos(v - x3, p) - two * (s1 * j % p), p)
  let z3 = mod_pos((p1.z + p2.z) * (p1.z + p2.z) - z1z1 - z2z2, p) * h % p
  { x: x3, y: y3, z: z3, }
}

///|
fn p256_scalar_mul(pt : P256Point, k : @bigint.BigInt) -> P256Point {
  let mut res = p256_infinity()
  let mut addend = pt
  let mut s = k
  while !s.is_zero() {
    if !(s & @bigint.BigInt::from_int(1)).is_zero() {
      res = p256_add(res, addend)
    }
    addend = p256_double(addend)
    s = s >> 1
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
  let three = @bigint.BigInt::from_int(3)
  let rhs = mod_pos(px * px % p256_p * px - three * px + p256_b, p256_p)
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
  let g : P256Point = {
    x: p256_gx,
    y: p256_gy,
    z: @bigint.BigInt::from_int(1),
  }
  match p256_to_affine(p256_scalar_mul(g, d_int)) {
    Some((qx, qy)) => (bigint_to_be(qx, 32), bigint_to_be(qy, 32))
    None => raise InvalidKey("derived point at infinity")
  }
}

///|
fn concat_bytes(parts : Array[BytesView]) -> Bytes {
  let buf = @buffer.Buffer(size_hint=96)
  for part in parts {
    buf.write_bytesview(part)
  }
  buf.to_bytes()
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
  let g : P256Point = {
    x: p256_gx,
    y: p256_gy,
    z: @bigint.BigInt::from_int(1),
  }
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
  let one = @bigint.BigInt::from_int(1)
  let g : P256Point = { x: p256_gx, y: p256_gy, z: one, }
  let q : P256Point = { x: bigint_from_be(x), y: bigint_from_be(y), z: one, }
  let pt = p256_add(p256_scalar_mul(g, u1), p256_scalar_mul(q, u2))
  match p256_to_affine(pt) {
    Some((rx, _ry)) => rx % p256_n == r
    None => false
  }
}
