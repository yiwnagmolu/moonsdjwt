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
fn mod_inv(a : @bigint.BigInt, modulus : @bigint.BigInt) -> @bigint.BigInt {
  let mut t = 0N
  let mut new_t = 1N
  let mut r = modulus
  let mut new_r = mod_pos(a, modulus)
  while !new_r.is_zero() {
    let q = r / new_r
    let next_t = t - q * new_t
    t = new_t
    new_t = next_t
    let next_r = r - q * new_r
    r = new_r
    new_r = next_r
  }
  if t.compare_int(0) < 0 {
    t + modulus
  } else {
    t
  }
}

///|
fn u256_limbs(k : @bigint.BigInt) -> (UInt64, UInt64, UInt64, UInt64) {
  (
    k.to_uint64(),
    (k >> 64).to_uint64(),
    (k >> 128).to_uint64(),
    (k >> 192).to_uint64(),
  )
}

///|
fn u256_bit(
  w0 : UInt64,
  w1 : UInt64,
  w2 : UInt64,
  w3 : UInt64,
  i : Int32,
) -> Bool {
  let word = if i < 64 {
    w0
  } else if i < 128 {
    w1
  } else if i < 192 {
    w2
  } else {
    w3
  }
  ((word >> (i & 63)) & 1UL) != 0UL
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
let p256_comb_table : FixedArray[P256Point] = [
  { x: 1N, y: 1N, z: 0N, },
  {
    x: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296N,
    y: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5N,
    z: 1N,
  },
  {
    x: 0x0fa822bc2811aaa58492592e326e25de29493baaad651f7e90e75cb48e14db63N,
    y: 0xbff44ae8f5dba80d6f4ad4bcb3df188b34b1a65050fe82f5e41124545f462ee7N,
    z: 1N,
  },
  {
    x: 0x300a4bbc89d6726fb257c0de95e02789e96c98fd0d35f1fa93391ce2097992afN,
    y: 0x72aac7e0d09b46447f1ddb25ff1e3c6f5bb1eeada9d806a5aa54a291c08127a0N,
    z: 1N,
  },
  {
    x: 0x447d739beedb5e67fb982fd588c6766efc35ff7dc297eac357c84fc9d789bd85N,
    y: 0x2d4825ab834131eee12e9d953a4aaff73d349b95a7fae5000c7e33c972e25b32N,
    z: 1N,
  },
  {
    x: 0xef9519328a9c72ffddc6068bb91dfc60ef7fbd2b1a0a11b713949c932a1d367fN,
    y: 0x611e9fc37dbb2c9bc1ee9807022c219c23183b0895ca1740196035a77376d8a8N,
    z: 1N,
  },
  {
    x: 0x550663797b51f5d87dea6482e11238bf2936df5ec6c9bc36cae2b1920b57f4bcN,
    y: 0x157164848aecb8510afa40018d9d50e59fb3d576dbdefbe144ffe216348a964cN,
    z: 1N,
  },
  {
    x: 0xeb5d7745b21141eaa2e8f483f43e43917ccd84e70d715f26e48ecafffc5cde01N,
    y: 0xeafd72ebdbecc17b0990e6a158006cee85f22cfe2844b645cac917e2731a3479N,
    z: 1N,
  },
  {
    x: 0xa6d39677a78492762736ff8344315fc596439591a3c6b94a6cf20ffb313728beN,
    y: 0x674f84749b0b881666b8babd2d27ecdf824a920c2284059bf2bab833c357f5f4N,
    z: 1N,
  },
  {
    x: 0x4e769e7672c9ddad31855f7db8c7fedb74e02f080203a56b2df48c04677c8a3eN,
    y: 0x42b99082de8306631ec0057206947281fb9ae16f3b9122a5a4c36165b824bbb0N,
    z: 1N,
  },
  {
    x: 0x78878ef61c6ce04d7fdc1ca008a1c478d1f89e799c0ce1316ef95150dda868b9N,
    y: 0xb6cb3f5d7b72c321de53142c12309def6ace570ebde08d4f9c62b9121fe0d976N,
    z: 1N,
  },
  {
    x: 0x0c88bc4d716b1287595c5220812ffcae5b82dd5bd54fb4967f991ed2c31a3573N,
    y: 0xdd5ddea3f3901dc618d1b5b39c04e6aa7c8181f4df2564f33a57bf635f48aca8N,
    z: 1N,
  },
  {
    x: 0x68f344af6b317466efe0a423083e49f343a0a28c42ba792fe96a79fb3e72ad0cN,
    y: 0x31b9c405f8540a20604ed93c24d67ff3668bfc2271f5c626cdfe17db3fb24d4aN,
    z: 1N,
  },
  {
    x: 0x4052bf4b6f461db9663c62c3edbad7a00d1a10144ec39c28d36b4789a2582e7fN,
    y: 0xfecf4d5190b0fc61862be6bd71d70cc8e724f33999bfcc5b235a27c3188d25ebN,
    z: 1N,
  },
  {
    x: 0x1eddbae2c802e41a123202a8f62bff7aafdf5cc08526a7a474346c10a1d4cfacN,
    y: 0x43104d86560ebcfc0c45f45273db33a036e06b7e4c7019178fa0af2dd603f844N,
    z: 1N,
  },
  {
    x: 0xb48e26b484f7a21c0a4a46fb6aaf363a66b0de3225c4744b9615b5110d1d78e5N,
    y: 0xfac015404d4d3dab64131bcdfed6f668c004e4048b7b0f9806ebb0f621a01b2dN,
    z: 1N,
  },
]

///|
fn p256_base_mul(k : @bigint.BigInt) -> P256Point {
  let s = mod_pos(k, p256_n)
  if s.is_zero() {
    return p256_infinity()
  }
  let (w0, w1, w2, w3) = u256_limbs(s)
  let mut res = p256_infinity()
  let mut i = 63
  while i >= 0 {
    if !p256_is_infinity(res) {
      res = p256_double(res)
    }
    let idx = (((w0 >> i) & 1UL) |
    (((w1 >> i) & 1UL) << 1) |
    (((w2 >> i) & 1UL) << 2) |
    (((w3 >> i) & 1UL) << 3)).to_int()
    if idx != 0 {
      res = if p256_is_infinity(res) {
        p256_comb_table[idx]
      } else {
        p256_add(res, p256_comb_table[idx])
      }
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
  let max_len = if b1_len > b2_len { b1_len } else { b2_len }
  let (u1_0, u1_1, u1_2, u1_3) = u256_limbs(u1)
  let (u2_0, u2_1, u2_2, u2_3) = u256_limbs(u2)
  let mut i = max_len - 1
  let mut res = p256_infinity()
  while i >= 0 {
    res = p256_double(res)
    let bit1 = u256_bit(u1_0, u1_1, u1_2, u1_3, i)
    let bit2 = u256_bit(u2_0, u2_1, u2_2, u2_3, i)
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
  match p256_to_affine(p256_base_mul(d_int)) {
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
  for _attempt in 0..<128 {
    v = hmac_sha256(key=k[:], data=v[:])
    let cand_k = bigint_from_be(v[:])
    if cand_k.compare_int(1) >= 0 && cand_k < p256_n {
      match p256_to_affine(p256_base_mul(cand_k)) {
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
