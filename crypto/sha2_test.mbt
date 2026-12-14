///|
test "FIPS 180-4 SHA-256 empty, abc, and multi-block vectors" {
  assert_eq(
    @hex.encode(@crypto.sha256(b""[:])[:]),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  )
  assert_eq(
    @hex.encode(@crypto.sha256(b"abc"[:])[:]),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  )
  assert_eq(
    @hex.encode(
      @crypto.sha256(
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"[:],
      )[:],
    ),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
  )
  // 55, 56, 64 byte padding boundary regression
  let b55 = Bytes::make(55, b'a')
  let b56 = Bytes::make(56, b'a')
  let b64 = Bytes::make(64, b'a')
  assert_eq(
    @hex.encode(@crypto.sha256(b55[:])[:]),
    "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
  )
  assert_eq(
    @hex.encode(@crypto.sha256(b56[:])[:]),
    "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
  )
  assert_eq(
    @hex.encode(@crypto.sha256(b64[:])[:]),
    "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
  )
}

///|
test "FIPS 180-4 SHA-384 and SHA-512 vectors" {
  assert_eq(
    @hex.encode(@crypto.sha384(b"abc"[:])[:]),
    "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
  )
  assert_eq(
    @hex.encode(
      @crypto.sha384(
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"[:],
      )[:],
    ),
    "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
  )
  assert_eq(
    @hex.encode(@crypto.sha512(b"abc"[:])[:]),
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
  )
  // 111, 112, 128 byte padding boundaries for 128-byte block
  let b111 = Bytes::make(111, b'a')
  let b112 = Bytes::make(112, b'a')
  let b128 = Bytes::make(128, b'a')
  assert_eq(
    @hex.encode(@crypto.sha512(b111[:])[:]),
    "fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef86818196921760b4beff48404df811b953828274461673c68d04e297b0eb7b2b4d60fc6b566a2",
  )
  assert_eq(
    @hex.encode(@crypto.sha512(b112[:])[:]),
    "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca",
  )
  assert_eq(
    @hex.encode(@crypto.sha512(b128[:])[:]),
    "b73d1929aa615934e61a871596b3f3b33359f42b8175602e89f7e06e5f658a243667807ed300314b95cacdd579f3e33abdfbe351909519a846d465c59582f321",
  )
}

///|
test "RFC 4231 HMAC test vectors and RFC 9901 Section 4.2.3 Disclosure digest" {
  // RFC 4231 Test Case 1
  let key1 = Bytes::make(20, b'\x0b')
  let data1 = b"Hi There"
  assert_eq(
    @hex.encode(@crypto.hmac_sha256(key=key1[:], data=data1[:])[:]),
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
  )
  assert_eq(
    @hex.encode(@crypto.hmac_sha384(key=key1[:], data=data1[:])[:]),
    "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
  )
  assert_eq(
    @hex.encode(@crypto.hmac_sha512(key=key1[:], data=data1[:])[:]),
    "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
  )
  // RFC 4231 Test Case 6 (key > block_size: 131 bytes of 0xaa)
  let key6 = Bytes::make(131, b'\xaa')
  let data6 = b"Test Using Larger Than Block-Size Key - Hash Key First"
  assert_eq(
    @hex.encode(@crypto.hmac_sha256(key=key6[:], data=data6[:])[:]),
    "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
  )
  // RFC 9901 Section 4.2.3 Disclosure digest
  let disclosure = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0"
  let digest = @crypto.sha256(@utf8.encode(disclosure)[:])
  assert_eq(
    @crypto.base64url_encode(digest[:]),
    "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0",
  )
}
