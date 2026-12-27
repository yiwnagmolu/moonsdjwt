///|
test "bench holder exact paths" (it : @bench.T) {
  let key = try! @jws.PrivateJwk::parse(
    "{\"kty\":\"oct\",\"k\":\"c2VjcmV0LWtleS0zMi1ieXRlcy1sb25nLTAxMjM0NTY\"}"[:],
  )
  let claims : Map[String, Json] = Map([])
  let paths : Array[String] = []
  for i in 0..<256 {
    let path = "attr_" + i.to_string()
    claims[path] = Json::string("test")
    paths.push(path)
  }
  let frame = try! @moonsdjwt.ClaimFrame::from_paths(paths)
  let signer = try! @jws.JwkSigner::new(key, alg="HS256")
  let issued = try! @moonsdjwt.issue_sd_jwt(
    claims,
    frame,
    signer,
    salt_source=@moonsdjwt.Seeded("selection-bench"),
  )
  let wallet = try! @moonsdjwt.HolderCredential::receive(
    issued.compact[:],
    @jws.JwkVerifier::new(key.to_public(), expected_alg="HS256"),
  )
  for count in [1, 128] {
    let selected = paths[:count].to_owned()
    it.bench(
      fn() { it.keep(try! wallet.select_disclosures(selected)) },
      name="select " + count.to_string() + " of 256",
    )
  }
}
