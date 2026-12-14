///|
test "SdJwtError equality and Show formatting" {
  let err : @moonsdjwt.SdJwtError = @moonsdjwt.AlgorithmNoneForbidden
  assert_eq(err, @moonsdjwt.AlgorithmNoneForbidden)
  assert_eq(err.to_string(), "AlgorithmNoneForbidden")
  let nested : @moonsdjwt.SdJwtError = @moonsdjwt.MaxDepthExceeded(32)
  assert_true(nested.to_string().contains("32"))
}
