///|
test "RFC 8032 Section 7.1 Ed25519 test vectors 1, 2, 3" {
  // TEST 1: empty message
  let seed1 = @hex.decode(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"[:],
  )
  let pk1_expected = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
  let sig1_expected = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
  let pk1 = @crypto.ed25519_public_from_seed(seed1[:])
  assert_eq(@hex.encode(pk1[:]), pk1_expected)
  let sig1 = @crypto.ed25519_sign(seed1[:], b""[:])
  assert_eq(@hex.encode(sig1[:]), sig1_expected)
  assert_true(@crypto.ed25519_verify(pk1[:], b""[:], sig1[:]))
  assert_false(@crypto.ed25519_verify(pk1[:], b"x"[:], sig1[:]))

  // TEST 2: 1-byte message 0x72
  let seed2 = @hex.decode(
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"[:],
  )
  let pk2_expected = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
  let sig2_expected = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
  let pk2 = @crypto.ed25519_public_from_seed(seed2[:])
  assert_eq(@hex.encode(pk2[:]), pk2_expected)
  let sig2 = @crypto.ed25519_sign(seed2[:], b"\x72"[:])
  assert_eq(@hex.encode(sig2[:]), sig2_expected)
  assert_true(@crypto.ed25519_verify(pk2[:], b"\x72"[:], sig2[:]))

  // TEST 3: 2-byte message 0xaf82
  let seed3 = @hex.decode(
    "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"[:],
  )
  let pk3_expected = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
  let sig3_expected = "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
  let pk3 = @crypto.ed25519_public_from_seed(seed3[:])
  assert_eq(@hex.encode(pk3[:]), pk3_expected)
  let sig3 = @crypto.ed25519_sign(seed3[:], b"\xaf\x82"[:])
  assert_eq(@hex.encode(sig3[:]), sig3_expected)
  assert_true(@crypto.ed25519_verify(pk3[:], b"\xaf\x82"[:], sig3[:]))

  // Non-canonical S >= L malleability check
  let bad_sig = FixedArray::makei(64, fn(i) { sig3[i] })
  bad_sig[63] = (bad_sig[63].to_int() | 0x80).to_byte()
  assert_false(
    @crypto.ed25519_verify(
      pk3[:],
      b"\xaf\x82"[:],
      Bytes::from_array(bad_sig)[:],
    ),
  )
}

///|
test "NIST P-256 deterministic ES256 sign/verify and RFC 9901 Section 5.1 live verification" {
  // Known P-256 scalar roundtrip
  let priv_d = @hex.decode(
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"[:],
  )
  let (pub_x, pub_y) = @crypto.p256_public_from_private(priv_d[:])
  // RFC 6979 P-256 test vector public key (sample)
  assert_eq(
    @hex.encode(pub_x[:]),
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
  )
  assert_eq(
    @hex.encode(pub_y[:]),
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
  )
  // RFC 6979 A.2.5 P-256 SHA-256("sample") exact signature!
  let sig_sample = @crypto.es256_sign(priv_d[:], b"sample"[:])
  assert_eq(
    @hex.encode(sig_sample[:]),
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
  )
  assert_true(
    @crypto.es256_verify(pub_x[:], pub_y[:], b"sample"[:], sig_sample[:]),
  )
  assert_false(
    @crypto.es256_verify(pub_x[:], pub_y[:], b"Sample"[:], sig_sample[:]),
  )
  // Off-curve public key must fail validation and verification
  let bad_y = FixedArray::makei(32, fn(i) { pub_y[i] })
  bad_y[31] = (bad_y[31].to_int() ^ 1).to_byte()
  assert_false(
    @crypto.p256_is_valid_public(pub_x[:], Bytes::from_array(bad_y)[:]),
  )
  assert_false(
    @crypto.es256_verify(
      pub_x[:],
      Bytes::from_array(bad_y)[:],
      b"sample"[:],
      sig_sample[:],
    ),
  )

  // Real RFC 9901 Section 5.1 Issuer-signed JWT & Appendix A.5 EC P-256 public key
  let rfc_x = @crypto.base64url_decode(
    "b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ"[:],
  )
  let rfc_y = @crypto.base64url_decode(
    "Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8"[:],
  )
  assert_true(@crypto.p256_is_valid_public(rfc_x[:], rfc_y[:]))
  let signing_input = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0.eyJfc2QiOiBbIkNyUWU3UzVrcUJBSHQtbk1ZWGdjNmJkdDJTSDVhVFkxc1VfTS1QZ2tqUEkiLCAiSnpZakg0c3ZsaUgwUjNQeUVNZmVadTZKdDY5dTVxZWhabzdGN0VQWWxTRSIsICJQb3JGYnBLdVZ1Nnh5bUphZ3ZrRnNGWEFiUm9jMkpHbEFVQTJCQTRvN2NJIiwgIlRHZjRvTGJnd2Q1SlFhSHlLVlFaVTlVZEdFMHc1cnREc3JaemZVYW9tTG8iLCAiWFFfM2tQS3QxWHlYN0tBTmtxVlI2eVoyVmE1TnJQSXZQWWJ5TXZSS0JNTSIsICJYekZyendzY002R242Q0pEYzZ2Vks4QmtNbmZHOHZPU0tmcFBJWmRBZmRFIiwgImdiT3NJNEVkcTJ4Mkt3LXc1d1BFemFrb2I5aFYxY1JEMEFUTjNvUUw5Sk0iLCAianN1OXlWdWx3UVFsaEZsTV8zSmx6TWFTRnpnbGhRRzBEcGZheVF3TFVLNCJdLCAiaXNzIjogImh0dHBzOi8vaXNzdWVyLmV4YW1wbGUuY29tIiwgImlhdCI6IDE2ODMwMDAwMDAsICJleHAiOiAxODgzMDAwMDAwLCAic3ViIjogInVzZXJfNDIiLCAibmF0aW9uYWxpdGllcyI6IFt7Ii4uLiI6ICJwRm5kamtaX1ZDem15VGE2VWpsWm8zZGgta284YUlLUWM5RGxHemhhVllvIn0sIHsiLi4uIjogIjdDZjZKa1B1ZHJ5M2xjYndIZ2VaOGtoQXYxVTFPU2xlclAwVmtCSnJXWjAifV0sICJfc2RfYWxnIjogInNoYS0yNTYiLCAiY25mIjogeyJqd2siOiB7Imt0eSI6ICJFQyIsICJjcnYiOiAiUC0yNTYiLCAieCI6ICJUQ0FFUjE5WnZ1M09IRjRqNFc0dmZTVm9ISVAxSUxpbERsczd2Q2VHZW1jIiwgInkiOiAiWnhqaVdXYlpNUUdIVldLVlE0aGJTSWlyc1ZmdWVjQ0U2dDRqVDlGMkhaUSJ9fX0"
  let rfc_sig = @crypto.base64url_decode(
    "MczwjBFGtzf-6WMT-hIvYbkb11NrV1WMO-jTijpMPNbswNzZ87wY2uHz-CXo6R04b7jYrpj9mNRAvVssXou1iw"[:],
  )
  assert_true(
    @crypto.es256_verify(
      rfc_x[:],
      rfc_y[:],
      @utf8.encode(signing_input)[:],
      rfc_sig[:],
    ),
  )
}
