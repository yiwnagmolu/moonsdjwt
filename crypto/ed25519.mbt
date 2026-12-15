///|
let ed_p : @bigint.BigInt = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedN

///|
let ed_l : @bigint.BigInt = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3edN

///|
let ed_d : @bigint.BigInt = 0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3N

///|
let ed_sqrt_m1 : @bigint.BigInt = 0x2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0N

///|
let ed_bx : @bigint.BigInt = 0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51aN

///|
let ed_by : @bigint.BigInt = 0x6666666666666666666666666666666666666666666666666666666666666658N

///|
priv struct EdPoint {
  x : @bigint.BigInt
  y : @bigint.BigInt
  z : @bigint.BigInt
  t : @bigint.BigInt
}

///|
fn ed_identity() -> EdPoint {
  { x: 0N, y: 1N, z: 1N, t: 0N, }
}

///|
fn ed_base() -> EdPoint {
  { x: ed_bx, y: ed_by, z: 1N, t: ed_bx * ed_by % ed_p, }
}

///|
fn ed_double(pt : EdPoint) -> EdPoint {
  let p = ed_p
  let a = pt.x * pt.x % p
  let b = pt.y * pt.y % p
  let c = 2N * (pt.z * pt.z % p) % p
  let xpy = (pt.x + pt.y) % p
  let e = mod_pos(xpy * xpy - a - b, p)
  let g = mod_pos(b - a, p)
  let f = mod_pos(c - g, p)
  let h = (a + b) % p
  { x: e * f % p, y: g * h % p, t: e * h % p, z: f * g % p, }
}

///|
let ed_comb_table : FixedArray[EdPoint] = [
  { x: 0N, y: 1N, z: 1N, t: 0N, },
  {
    x: 0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51aN,
    y: 0x6666666666666666666666666666666666666666666666666666666666666658N,
    z: 1N,
    t: 0x67875f0fd78b766566ea4e8e64abe37d20f09f80775152f56dde8ab3a5b7dda3N,
  },
  {
    x: 0x6222bd88bf2df9d5d44b60cfb4a08a960078db7ed51a35eb3e0b6b8ff4eda202N,
    y: 0x325bb42ea4ed025dd6bdaed261b7c4f5410b608ba902b068f1efa5782e45313N,
    z: 1N,
    t: 0x628b09e2c7d3ae0ac79980e6400945603b0abe0e9cc4bf862dfd92e9b6740859N,
  },
  {
    x: 0xeba91a79c294ffdb87d9bf23b1950ab2cdd6232ff3a78c41a70066761ccfba2N,
    y: 0x1830473eabea7f2d85970edec32c93a15ab5d1f8670d959be5e5bf1dfe515e46N,
    z: 1N,
    t: 0x38cd1113ce400af30752b8d9a211252569a109963ffd32b5fdd346f682dffb70N,
  },
  {
    x: 0x4c27afff3c45f32c952d3984e14e29a098e685c9c2e723e5fc8047ae60b7e824N,
    y: 0x5f2c99e6526dc87d95f11eb626c29c3a90d0be1e51a4c49e5bbabd114bf5a66bN,
    z: 1N,
    t: 0x5a164fd0bf4602fd4e1560007924b6a147864826663ada9e9e731c946f1338aN,
  },
  {
    x: 0x6e64e5552b88e48f8ab3c1be8cc36053b0e6ec0831ecbce6fbe2fd29680c969aN,
    y: 0x383c510fa4cb58be6a9dfc9339b85145363911589ec5521025352a647bafd09bN,
    z: 1N,
    t: 0x475c61f85104d8f957bf2eb8a9b9359143fe5278783b8d60a138b0bc814683a9N,
  },
  {
    x: 0x6df2bc1dd81f344bc8180dc3e38f5e86538070539bf8a6418bf30e6343abca05N,
    y: 0x6062ddf137a687588981530eef9249a1e95d4c5d9f94e1a189f3f6d9dfbe3a34N,
    z: 1N,
    t: 0x507c022625b2cb8ae6d770e8bef719ecf7e588d0d848fc9293ced87b5a25f8b2N,
  },
  {
    x: 0x31ed9d6f7225f3c0d8499b7c7b071f2173f332e16a0970ea527dc68c1b9d5a63N,
    y: 0x3d4728fdfdaa932eb0071c13493bb73e7b853293ad112811e671924054363667N,
    z: 1N,
    t: 0x4e602baf8e2ea5c4c1b485c50baf8fb70f574737e8f44232703bcdde2865fb39N,
  },
  {
    x: 0x1bc7af1e38185e7c2d8d04371c7e177d7a9ddee1b81d7d26db7ad644c7dad28dN,
    y: 0x61d909d855661f2f7a5eef87795dc0491d027e12631b270fcaf2f65900314833N,
    z: 1N,
    t: 0x1a340b8054b8fa44ccb664de4b1f0fbd9bb8f23656de7ef851b845216636c2c7N,
  },
  {
    x: 0x2c61c297ad5e20346564c74db6f53a5fafab365654c7f1085ccfca307b06838N,
    y: 0x42da0c66e5a933bd91902dd2dcbffaf38663fd76671c602f84c0637504f259bcN,
    z: 1N,
    t: 0x1000b139fe2a7a473775e5bd61e14f1c18da8620d20a1ca410a39d3a0c62d525N,
  },
  {
    x: 0x71663cb3a064ed8ef0c78bc5774f5869eb06154dd06306571492ecc266f4ca27N,
    y: 0x5d1f56fd1c0066d347785e62f2da6c0da5305ff6fa27f8642770fe0d0ada2dc6N,
    z: 1N,
    t: 0x496c664dda39a2ec6fe384e6bc0941f9bbedf37335dc5fb75daa6b49857246f5N,
  },
  {
    x: 0x3cee130e0b5ee0f496d7e9d6319f022923e7a4c0bc2b5cc9270efdd84cf46f3fN,
    y: 0x3f23754593f82791a063cff2671d1f4718f65dd087d4ae97a4c391763df2ed09N,
    z: 1N,
    t: 0x7508f66c391c3f9a437f5bc62ce7e6e9e368f6c580145b2b8a1443937c932898N,
  },
  {
    x: 0x76814f15876d2358491519ae1b8db034a289a9f5f77f7041969364dd23adf1d1N,
    y: 0xdbd9ebed6b22a966ea4f5ab8bcfa83768db630feb2f424e8d54accfeab523fbN,
    z: 1N,
    t: 0x3e24e5a84d47018e231c89378e61343274952ad4d4939cf17caf4939fdc53b75N,
  },
  {
    x: 0x6dc27cfcfa37b9d984760cb862c911fc0b950483c6c47647178a8301cfa942b4N,
    y: 0x7208c6f10beaa14d1c54d972b5092e831922b7f9cc2791bc488f8cbb04b33e58N,
    z: 1N,
    t: 0x56bc37c131eb33fa88ad21d868da1f1bb877862f14425500f6948eda40a20b6bN,
  },
  {
    x: 0x30d3a8448fc12e00038fb07cead8d910df47ddd66b11ddc08a0a56806e7a8746N,
    y: 0x3ab1d43a6d02b8caaae15b9a320c93525de79c82a751ed8503dcad34f9a28906N,
    z: 1N,
    t: 0x4ee2d2cb8206f1113840d793118011642debe8ad5505c29153d91c4b6d080106N,
  },
  {
    x: 0x647cefbcab011849429fde2a35c9f27a7194cabd8076ac32386b100db5be5ff0N,
    y: 0x25183a9990c7e779178bc9453c2ed620084a91b7e00a6e58db13db59923d583fN,
    z: 1N,
    t: 0x410e27a5f4c090af89147b95318621a30c27d3b054b27a2788943d9d8ec9fefN,
  },
]

///|
fn ed_add(p1 : EdPoint, p2 : EdPoint) -> EdPoint {
  let p = ed_p
  let a = mod_pos(mod_pos(p1.y - p1.x, p) * mod_pos(p2.y - p2.x, p), p)
  let b = mod_pos((p1.y + p1.x) * (p2.y + p2.x), p)
  let c = p1.t * 2N % p * ed_d % p * p2.t % p
  let d = if p2.z == 1N { p1.z * 2N % p } else { p1.z * 2N % p * p2.z % p }
  let e = mod_pos(b - a, p)
  let f = mod_pos(d - c, p)
  let g = mod_pos(d + c, p)
  let h = mod_pos(b + a, p)
  { x: e * f % p, y: g * h % p, t: e * h % p, z: f * g % p, }
}

///|
fn ed_base_mul(scalar : @bigint.BigInt) -> EdPoint {
  if scalar <= 0N {
    return ed_identity()
  }
  let (w0, w1, w2, w3) = u256_limbs(scalar)
  let mut res = ed_identity()
  let mut started = false
  let mut i = 63
  while i >= 0 {
    if started {
      res = ed_double(res)
    }
    let idx = (((w0 >> i) & 1UL) |
    (((w1 >> i) & 1UL) << 1) |
    (((w2 >> i) & 1UL) << 2) |
    (((w3 >> i) & 1UL) << 3)).to_int()
    if idx != 0 {
      if started {
        res = ed_add(res, ed_comb_table[idx])
      } else {
        res = ed_comb_table[idx]
        started = true
      }
    }
    i -= 1
  }
  res
}

///|
fn ed_shamir_mul(
  p1 : EdPoint,
  u1 : @bigint.BigInt,
  p2 : EdPoint,
  u2 : @bigint.BigInt,
) -> EdPoint {
  let p12 = ed_add(p1, p2)
  let b1_len = u1.bit_length()
  let b2_len = u2.bit_length()
  let max_len = if b1_len > b2_len { b1_len } else { b2_len }
  let (u1_0, u1_1, u1_2, u1_3) = u256_limbs(u1)
  let (u2_0, u2_1, u2_2, u2_3) = u256_limbs(u2)
  let mut i = max_len - 1
  let mut res = ed_identity()
  while i >= 0 {
    res = ed_double(res)
    let bit1 = u256_bit(u1_0, u1_1, u1_2, u1_3, i)
    let bit2 = u256_bit(u2_0, u2_1, u2_2, u2_3, i)
    if bit1 && bit2 {
      res = ed_add(res, p12)
    } else if bit1 {
      res = ed_add(res, p1)
    } else if bit2 {
      res = ed_add(res, p2)
    }
    i -= 1
  }
  res
}

///|
fn ed_compress(pt : EdPoint) -> Bytes {
  let zinv = mod_inv(pt.z, ed_p)
  let x = pt.x * zinv % ed_p
  let y = pt.y * zinv % ed_p
  let le = bigint_to_le(y, 32)
  let out = FixedArray::makei(32, fn(i) { le[i] })
  if !(x & 1N).is_zero() {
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
  let y2 = y * y % p
  let u = mod_pos(y2 - 1N, p)
  let v = mod_pos(ed_d * y2 + 1N, p)
  let v3 = v * v % p * v % p
  let v7 = v3 * v3 % p * v % p
  let exp = (p - 5N) >> 3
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
  let x_lsb = (x & 1N).to_int()
  if x_lsb != x_sign {
    x = p - x
  }
  Some({ x, y, z: 1N, t: x * y % p, })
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
  ed_compress(ed_base_mul(s))
}

///|
fn ed25519_sign_core(
  seed : BytesView,
  public_key : BytesView?,
  message : BytesView,
) -> Bytes raise CryptoError {
  if seed.length() != 32 {
    raise InvalidKey("Ed25519 private seed must be 32 bytes")
  }
  let h = sha512(seed)
  let s = ed_clamp_scalar(h[0:32])
  let prefix = h[32:64]
  let pub_bytes = match public_key {
    Some(pk) => {
      if pk.length() != 32 {
        raise InvalidKey("Ed25519 public key must be 32 bytes")
      }
      pk
    }
    None => ed_compress(ed_base_mul(s))[:]
  }
  let r_hash = sha512(concat_bytes([prefix, message])[:])
  let r = bigint_from_le(r_hash[:]) % ed_l
  let r_bytes = ed_compress(ed_base_mul(r))
  let k_hash = sha512(concat_bytes([r_bytes[:], pub_bytes, message])[:])
  let k = bigint_from_le(k_hash[:]) % ed_l
  let s_sig = (r + k * s) % ed_l
  concat_bytes([r_bytes[:], bigint_to_le(s_sig, 32)[:]])
}

///|
/// Sign `message` with a 32-byte Ed25519 private `seed` per RFC 8032, returning
/// the 64-byte `R || S` signature.
pub fn ed25519_sign(
  seed : BytesView,
  message : BytesView,
) -> Bytes raise CryptoError {
  ed25519_sign_core(seed, None, message)
}

///|
/// Sign `message` using a pre-derived 32-byte Ed25519 `public_key` alongside
/// `seed`, avoiding recomputing the public key point during signing.
pub fn ed25519_sign_with_public(
  seed : BytesView,
  public_key : BytesView,
  message : BytesView,
) -> Bytes raise CryptoError {
  ed25519_sign_core(seed, Some(public_key), message)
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
  let neg_a : EdPoint = {
    x: mod_pos(-a_pt.x, ed_p),
    y: a_pt.y,
    z: a_pt.z,
    t: mod_pos(-a_pt.t, ed_p),
  }
  let diff = ed_shamir_mul(ed_base(), s_val, neg_a, k)
  ed_points_equal(diff, r_pt)
}
