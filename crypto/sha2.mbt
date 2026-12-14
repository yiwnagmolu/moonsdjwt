///|
let sha256_k : FixedArray[UInt32] = [
  0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
  0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
  0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
  0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
  0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
  0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
  0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
  0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
  0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
  0xc67178f2U,
]

///|
let sha512_k : FixedArray[UInt64] = [
  0x428a2f98d728ae22UL, 0x7137449123ef65cdUL, 0xb5c0fbcfec4d3b2fUL, 0xe9b5dba58189dbbcUL,
  0x3956c25bf348b538UL, 0x59f111f1b605d019UL, 0x923f82a4af194f9bUL, 0xab1c5ed5da6d8118UL,
  0xd807aa98a3030242UL, 0x12835b0145706fbeUL, 0x243185be4ee4b28cUL, 0x550c7dc3d5ffb4e2UL,
  0x72be5d74f27b896fUL, 0x80deb1fe3b1696b1UL, 0x9bdc06a725c71235UL, 0xc19bf174cf692694UL,
  0xe49b69c19ef14ad2UL, 0xefbe4786384f25e3UL, 0x0fc19dc68b8cd5b5UL, 0x240ca1cc77ac9c65UL,
  0x2de92c6f592b0275UL, 0x4a7484aa6ea6e483UL, 0x5cb0a9dcbd41fbd4UL, 0x76f988da831153b5UL,
  0x983e5152ee66dfabUL, 0xa831c66d2db43210UL, 0xb00327c898fb213fUL, 0xbf597fc7beef0ee4UL,
  0xc6e00bf33da88fc2UL, 0xd5a79147930aa725UL, 0x06ca6351e003826fUL, 0x142929670a0e6e70UL,
  0x27b70a8546d22ffcUL, 0x2e1b21385c26c926UL, 0x4d2c6dfc5ac42aedUL, 0x53380d139d95b3dfUL,
  0x650a73548baf63deUL, 0x766a0abb3c77b2a8UL, 0x81c2c92e47edaee6UL, 0x92722c851482353bUL,
  0xa2bfe8a14cf10364UL, 0xa81a664bbc423001UL, 0xc24b8b70d0f89791UL, 0xc76c51a30654be30UL,
  0xd192e819d6ef5218UL, 0xd69906245565a910UL, 0xf40e35855771202aUL, 0x106aa07032bbd1b8UL,
  0x19a4c116b8d2d0c8UL, 0x1e376c085141ab53UL, 0x2748774cdf8eeb99UL, 0x34b0bcb5e19b48a8UL,
  0x391c0cb3c5c95a63UL, 0x4ed8aa4ae3418acbUL, 0x5b9cca4f7763e373UL, 0x682e6ff3d6b2b8a3UL,
  0x748f82ee5defb2fcUL, 0x78a5636f43172f60UL, 0x84c87814a1f0ab72UL, 0x8cc702081a6439ecUL,
  0x90befffa23631e28UL, 0xa4506cebde82bde9UL, 0xbef9a3f7b2c67915UL, 0xc67178f2e372532bUL,
  0xca273eceea26619cUL, 0xd186b8c721c0c207UL, 0xeada7dd6cde0eb1eUL, 0xf57d4f7fee6ed178UL,
  0x06f067aa72176fbaUL, 0x0a637dc5a2c898a6UL, 0x113f9804bef90daeUL, 0x1b710b35131c471bUL,
  0x28db77f523047d84UL, 0x32caab7b40c72493UL, 0x3c9ebe0a15c9bebcUL, 0x431d67c49c100d4cUL,
  0x4cc5d4becb3e42b6UL, 0x597f299cfc657e2aUL, 0x5fcb6fab3ad6faecUL, 0x6c44198c4a475817UL,
]

///|
fn rotr32(x : UInt32, n : Int32) -> UInt32 {
  (x >> n) | (x << (32 - n))
}

///|
fn rotr64(x : UInt64, n : Int32) -> UInt64 {
  (x >> n) | (x << (64 - n))
}

///|
fn read_u32_be(b : BytesView, off : Int32) -> UInt32 {
  (b[off].to_uint() << 24) |
  (b[off + 1].to_uint() << 16) |
  (b[off + 2].to_uint() << 8) |
  b[off + 3].to_uint()
}

///|
fn read_u64_be(b : BytesView, off : Int32) -> UInt64 {
  (b[off].to_uint64() << 56) |
  (b[off + 1].to_uint64() << 48) |
  (b[off + 2].to_uint64() << 40) |
  (b[off + 3].to_uint64() << 32) |
  (b[off + 4].to_uint64() << 24) |
  (b[off + 5].to_uint64() << 16) |
  (b[off + 6].to_uint64() << 8) |
  b[off + 7].to_uint64()
}

///|
fn put_u32_be(buf : FixedArray[Byte], off : Int32, v : UInt32) -> Unit {
  buf[off] = ((v >> 24) & 0xffU).to_byte()
  buf[off + 1] = ((v >> 16) & 0xffU).to_byte()
  buf[off + 2] = ((v >> 8) & 0xffU).to_byte()
  buf[off + 3] = (v & 0xffU).to_byte()
}

///|
fn put_u64_be(buf : FixedArray[Byte], off : Int32, v : UInt64) -> Unit {
  buf[off] = ((v >> 56) & 0xffUL).to_byte()
  buf[off + 1] = ((v >> 48) & 0xffUL).to_byte()
  buf[off + 2] = ((v >> 40) & 0xffUL).to_byte()
  buf[off + 3] = ((v >> 32) & 0xffUL).to_byte()
  buf[off + 4] = ((v >> 24) & 0xffUL).to_byte()
  buf[off + 5] = ((v >> 16) & 0xffUL).to_byte()
  buf[off + 6] = ((v >> 8) & 0xffUL).to_byte()
  buf[off + 7] = (v & 0xffUL).to_byte()
}

///|
fn sha256_block(
  h : FixedArray[UInt32],
  w : FixedArray[UInt32],
  block : BytesView,
  off : Int32,
) -> Unit {
  for t in 0..<16 {
    w[t] = read_u32_be(block, off + t * 4)
  }
  for t in 16..<64 {
    let s0 = rotr32(w[t - 15], 7) ^ rotr32(w[t - 15], 18) ^ (w[t - 15] >> 3)
    let s1 = rotr32(w[t - 2], 17) ^ rotr32(w[t - 2], 19) ^ (w[t - 2] >> 10)
    w[t] = w[t - 16] + s0 + w[t - 7] + s1
  }
  let mut a = h[0]
  let mut b = h[1]
  let mut c = h[2]
  let mut d = h[3]
  let mut e = h[4]
  let mut f = h[5]
  let mut g = h[6]
  let mut hh = h[7]
  for t in 0..<64 {
    let s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)
    let ch = (e & f) ^ ((e ^ 0xffffffffU) & g)
    let temp1 = hh + s1 + ch + sha256_k[t] + w[t]
    let s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)
    let maj = (a & b) ^ (a & c) ^ (b & c)
    let temp2 = s0 + maj
    hh = g
    g = f
    f = e
    e = d + temp1
    d = c
    c = b
    b = a
    a = temp1 + temp2
  }
  h[0] += a
  h[1] += b
  h[2] += c
  h[3] += d
  h[4] += e
  h[5] += f
  h[6] += g
  h[7] += hh
}

///|
/// Compute the FIPS 180-4 SHA-256 digest (32 bytes).
pub fn sha256(data : BytesView) -> Bytes {
  let len = data.length()
  let h : FixedArray[UInt32] = [
    0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU, 0x510e527fU, 0x9b05688cU,
    0x1f83d9abU, 0x5be0cd19U,
  ]
  let w = FixedArray::make(64, 0U)
  let mut off = 0
  while off + 64 <= len {
    sha256_block(h, w, data, off)
    off += 64
  }
  let rem = len - off
  let tail_len = if rem < 56 { 64 } else { 128 }
  let tail = FixedArray::make(tail_len, b'\x00')
  for i in 0..<rem {
    tail[i] = data[off + i]
  }
  tail[rem] = b'\x80'
  put_u64_be(tail, tail_len - 8, len.to_uint64() * 8UL)
  let tail_bytes = Bytes::from_array(tail)
  sha256_block(h, w, tail_bytes[:], 0)
  if tail_len == 128 {
    sha256_block(h, w, tail_bytes[:], 64)
  }
  let out = FixedArray::make(32, b'\x00')
  for i in 0..<8 {
    put_u32_be(out, i * 4, h[i])
  }
  Bytes::from_array(out)
}

///|
fn sha512_block(
  h : FixedArray[UInt64],
  w : FixedArray[UInt64],
  block : BytesView,
  off : Int32,
) -> Unit {
  for t in 0..<16 {
    w[t] = read_u64_be(block, off + t * 8)
  }
  for t in 16..<80 {
    let s0 = rotr64(w[t - 15], 1) ^ rotr64(w[t - 15], 8) ^ (w[t - 15] >> 7)
    let s1 = rotr64(w[t - 2], 19) ^ rotr64(w[t - 2], 61) ^ (w[t - 2] >> 6)
    w[t] = w[t - 16] + s0 + w[t - 7] + s1
  }
  let mut a = h[0]
  let mut b = h[1]
  let mut c = h[2]
  let mut d = h[3]
  let mut e = h[4]
  let mut f = h[5]
  let mut g = h[6]
  let mut hh = h[7]
  for t in 0..<80 {
    let s1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41)
    let ch = (e & f) ^ ((e ^ 0xffffffffffffffffUL) & g)
    let temp1 = hh + s1 + ch + sha512_k[t] + w[t]
    let s0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39)
    let maj = (a & b) ^ (a & c) ^ (b & c)
    let temp2 = s0 + maj
    hh = g
    g = f
    f = e
    e = d + temp1
    d = c
    c = b
    b = a
    a = temp1 + temp2
  }
  h[0] += a
  h[1] += b
  h[2] += c
  h[3] += d
  h[4] += e
  h[5] += f
  h[6] += g
  h[7] += hh
}

///|
fn sha512_core(
  data : BytesView,
  init_h : FixedArray[UInt64],
  out_words : Int32,
) -> Bytes {
  let len = data.length()
  let h = FixedArray::makei(8, fn(i) { init_h[i] })
  let w = FixedArray::make(80, 0UL)
  let mut off = 0
  while off + 128 <= len {
    sha512_block(h, w, data, off)
    off += 128
  }
  let rem = len - off
  let tail_len = if rem < 112 { 128 } else { 256 }
  let tail = FixedArray::make(tail_len, b'\x00')
  for i in 0..<rem {
    tail[i] = data[off + i]
  }
  tail[rem] = b'\x80'
  // High 64 bits of 128-bit bit length are 0 for practical byte buffers.
  put_u64_be(tail, tail_len - 8, len.to_uint64() * 8UL)
  let tail_bytes = Bytes::from_array(tail)
  sha512_block(h, w, tail_bytes[:], 0)
  if tail_len == 256 {
    sha512_block(h, w, tail_bytes[:], 128)
  }
  let out = FixedArray::make(out_words * 8, b'\x00')
  for i in 0..<out_words {
    put_u64_be(out, i * 8, h[i])
  }
  Bytes::from_array(out)
}

///|
/// Compute the FIPS 180-4 SHA-384 digest (48 bytes).
pub fn sha384(data : BytesView) -> Bytes {
  sha512_core(
    data,
    [
      0xcbbb9d5dc1059ed8UL, 0x629a292a367cd507UL, 0x9159015a3070dd17UL, 0x152fecd8f70e5939UL,
      0x67332667ffc00b31UL, 0x8eb44a8768581511UL, 0xdb0c2e0d64f98fa7UL, 0x47b5481dbefa4fa4UL,
    ],
    6,
  )
}

///|
/// Compute the FIPS 180-4 SHA-512 digest (64 bytes).
pub fn sha512(data : BytesView) -> Bytes {
  sha512_core(
    data,
    [
      0x6a09e667f3bcc908UL, 0xbb67ae8584caa73bUL, 0x3c6ef372fe94f82bUL, 0xa54ff53a5f1d36f1UL,
      0x510e527fade682d1UL, 0x9b05688c2b3e6c1fUL, 0x1f83d9abfb41bd6bUL, 0x5be0cd19137e2179UL,
    ],
    8,
  )
}

///|
fn hmac_core(
  block_size : Int32,
  hash_fn : (BytesView) -> Bytes,
  key : BytesView,
  data : BytesView,
) -> Bytes {
  let k0 = if key.length() > block_size { hash_fn(key)[:] } else { key }
  let inner = FixedArray::make(block_size + data.length(), b'\x36')
  for i in 0..<k0.length() {
    inner[i] = (k0[i].to_int() ^ 0x36).to_byte()
  }
  for i in 0..<data.length() {
    inner[block_size + i] = data[i]
  }
  let inner_hash = hash_fn(Bytes::from_array(inner)[:])
  let outer = FixedArray::make(block_size + inner_hash.length(), b'\x5c')
  for i in 0..<k0.length() {
    outer[i] = (k0[i].to_int() ^ 0x5c).to_byte()
  }
  for i in 0..<inner_hash.length() {
    outer[block_size + i] = inner_hash[i]
  }
  hash_fn(Bytes::from_array(outer)[:])
}

///|
/// Compute RFC 2104 HMAC-SHA-256 (32 bytes).
pub fn hmac_sha256(key~ : BytesView, data~ : BytesView) -> Bytes {
  hmac_core(64, sha256, key, data)
}

///|
/// Compute RFC 2104 HMAC-SHA-384 (48 bytes).
pub fn hmac_sha384(key~ : BytesView, data~ : BytesView) -> Bytes {
  hmac_core(128, sha384, key, data)
}

///|
/// Compute RFC 2104 HMAC-SHA-512 (64 bytes).
pub fn hmac_sha512(key~ : BytesView, data~ : BytesView) -> Bytes {
  hmac_core(128, sha512, key, data)
}
