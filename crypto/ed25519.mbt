///|
let ed_p : @bigint.BigInt = @bigint.BigInt::from_string(
  "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
  radix=16,
)

///|
let ed_l : @bigint.BigInt = @bigint.BigInt::from_string(
  "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
  radix=16,
)

///|
let ed_d : @bigint.BigInt = @bigint.BigInt::from_string(
  "52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3",
  radix=16,
)

///|
let ed_sqrt_m1 : @bigint.BigInt = @bigint.BigInt::from_string(
  "2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0",
  radix=16,
)

///|
let ed_bx : @bigint.BigInt = @bigint.BigInt::from_string(
  "216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a",
  radix=16,
)

///|
let ed_by : @bigint.BigInt = @bigint.BigInt::from_string(
  "6666666666666666666666666666666666666666666666666666666666666658",
  radix=16,
)

///|
priv struct EdPoint {
  x : @bigint.BigInt
  y : @bigint.BigInt
  z : @bigint.BigInt
  t : @bigint.BigInt
}

///|
fn ed_identity() -> EdPoint {
  let zero = @bigint.BigInt::from_int(0)
  let one = @bigint.BigInt::from_int(1)
  { x: zero, y: one, z: one, t: zero, }
}

///|
fn ed_base() -> EdPoint {
  let one = @bigint.BigInt::from_int(1)
  { x: ed_bx, y: ed_by, z: one, t: ed_bx * ed_by % ed_p, }
}

///|
fn ed_add(p1 : EdPoint, p2 : EdPoint) -> EdPoint {
  let p = ed_p
  let two = @bigint.BigInt::from_int(2)
  let a = mod_pos(mod_pos(p1.y - p1.x, p) * mod_pos(p2.y - p2.x, p), p)
  let b = mod_pos((p1.y + p1.x) * (p2.y + p2.x), p)
  let c = p1.t * two % p * ed_d % p * p2.t % p
  let d = p1.z * two % p * p2.z % p
  let e = mod_pos(b - a, p)
  let f = mod_pos(d - c, p)
  let g = mod_pos(d + c, p)
  let h = mod_pos(b + a, p)
  { x: e * f % p, y: g * h % p, t: e * h % p, z: f * g % p, }
}

///|
fn ed_scalar_mul(pt : EdPoint, scalar : @bigint.BigInt) -> EdPoint {
  let mut res = ed_identity()
  let mut addend = pt
  let mut s = scalar
  while !s.is_zero() {
    if !(s & @bigint.BigInt::from_int(1)).is_zero() {
      res = ed_add(res, addend)
    }
    addend = ed_add(addend, addend)
    s = s >> 1
  }
  res
}

///|
fn ed_compress(pt : EdPoint) -> Bytes {
  let zinv = mod_inv(pt.z, ed_p)
  let x = pt.x * zinv % ed_p
  let y = pt.y * zinv % ed_p
  let out = FixedArray::makei(32, fn(i) {
    let le = bigint_to_le(y, 32)
    le[i]
  })
  if !(x & @bigint.BigInt::from_int(1)).is_zero() {
    out[31] = (out[31].to_int() | 0x80).to_byte()
  }
  Bytes::from_array(out)
}

///|
fn ed_decompress(b : BytesView) -> EdPoint? {
  if b.length() != 32 {
    return None
  }
  let copy = FixedArray::makei(32, fn(i) { b[i] })
  let x_sign = (copy[31].to_int() >> 7) & 1
  copy[31] = (copy[31].to_int() & 0x7f).to_byte()
  let y = bigint_from_le(Bytes::from_array(copy)[:])
  if y >= ed_p {
    return None
  }
  let p = ed_p
  let one = @bigint.BigInt::from_int(1)
  let y2 = y * y % p
  let u = mod_pos(y2 - one, p)
  let v = mod_pos(ed_d * y2 + one, p)
  let v3 = v * v % p * v % p
  let v7 = v3 * v3 % p * v % p
  let exp = (p - @bigint.BigInt::from_int(5)) >> 3
  let uv3 = u * v3 % p
  let uv7 = u * v7 % p
  let mut x = uv3 * uv7.pow(exp, modulus=p) % p
  let vx2 = v * (x * x % p) % p
  if vx2 != u {
    if vx2 == mod_pos(-u, p) {
      x = x * ed_sqrt_m1 % p
    } else {
      return None
    }
  }
  if x.is_zero() && x_sign == 1 {
    return None
  }
  let x_lsb = (x & one).to_int()
  if x_lsb != x_sign {
    x = p - x
  }
  Some({ x, y, z: one, t: x * y % p, })
}

///|
fn ed_clamp_scalar(digest : BytesView) -> @bigint.BigInt {
  let clamped = FixedArray::makei(32, fn(i) { digest[i] })
  clamped[0] = (clamped[0].to_int() & 248).to_byte()
  clamped[31] = ((clamped[31].to_int() & 127) | 64).to_byte()
  bigint_from_le(Bytes::from_array(clamped)[:])
}

///|
fn ed_points_equal(p1 : EdPoint, p2 : EdPoint) -> Bool {
  let x1z2 = p1.x * p2.z % ed_p
  let x2z1 = p2.x * p1.z % ed_p
  let y1z2 = p1.y * p2.z % ed_p
  let y2z1 = p2.y * p1.z % ed_p
  x1z2 == x2z1 && y1z2 == y2z1
}

///|
/// Derive the 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed.
pub fn ed25519_public_from_seed(seed : BytesView) -> Bytes raise CryptoError {
  if seed.length() != 32 {
    raise InvalidKey("Ed25519 private seed must be 32 bytes")
  }
  let h = sha512(seed)
  let s = ed_clamp_scalar(h[0:32])
  ed_compress(ed_scalar_mul(ed_base(), s))
}

///|
/// Sign `message` with a 32-byte Ed25519 private `seed` per RFC 8032, returning
/// the 64-byte `R || S` signature.
pub fn ed25519_sign(
  seed : BytesView,
  message : BytesView,
) -> Bytes raise CryptoError {
  if seed.length() != 32 {
    raise InvalidKey("Ed25519 private seed must be 32 bytes")
  }
  let h = sha512(seed)
  let s = ed_clamp_scalar(h[0:32])
  let prefix = h[32:64]
  let pub_bytes = ed_compress(ed_scalar_mul(ed_base(), s))
  let r_hash = sha512(concat_bytes([prefix, message])[:])
  let r = bigint_from_le(r_hash[:]) % ed_l
  let r_bytes = ed_compress(ed_scalar_mul(ed_base(), r))
  let k_hash = sha512(concat_bytes([r_bytes[:], pub_bytes[:], message])[:])
  let k = bigint_from_le(k_hash[:]) % ed_l
  let s_sig = (r + k * s) % ed_l
  concat_bytes([r_bytes[:], bigint_to_le(s_sig, 32)[:]])
}

///|
/// Verify a 64-byte RFC 8032 Ed25519 signature against the 32-byte `public_key`
/// over `message`.
pub fn ed25519_verify(
  public_key : BytesView,
  message : BytesView,
  sig : BytesView,
) -> Bool {
  if public_key.length() != 32 || sig.length() != 64 {
    return false
  }
  let s_val = bigint_from_le(sig[32:64])
  if s_val >= ed_l {
    return false
  }
  let a_pt = match ed_decompress(public_key) {
    Some(pt) => pt
    None => return false
  }
  let r_pt = match ed_decompress(sig[0:32]) {
    Some(pt) => pt
    None => return false
  }
  let k_hash = sha512(concat_bytes([sig[0:32], public_key, message])[:])
  let k = bigint_from_le(k_hash[:]) % ed_l
  let lhs = ed_scalar_mul(ed_base(), s_val)
  let rhs = ed_add(r_pt, ed_scalar_mul(a_pt, k))
  ed_points_equal(lhs, rhs)
}
