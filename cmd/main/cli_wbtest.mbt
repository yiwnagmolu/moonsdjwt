///|
test "CLI issue -> present -> verify -> audit -> inspect dispatch" {
  let iss_priv = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE\"}"
  let iss_pub = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y\",\"y\":\"eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk\"}"
  let hold_priv = "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"}"
  let hold_pub = "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}"
  let claims = "{\"iss\":\"https://issuer.example\",\"sub\":\"u1\",\"given_name\":\"Alice\",\"email\":\"alice@example.com\"}"

  let issued_res = run_cli_args(
    [
      "issue", "--claims", claims, "--disclose", "given_name,email", "--decoys",
      "1", "--issuer-jwk", iss_priv, "--holder-jwk", hold_pub, "--typ", "example+sd-jwt",
      "--seed", "cli-seed",
    ][:],
  )
  assert_eq(issued_res.exit_code, 0)

  let pres_res = run_cli_args(
    [
      "present",
      issued_res.stdout,
      "--select",
      "given_name",
      "--holder-jwk",
      hold_priv,
      "--aud",
      "https://rp.example",
      "--nonce",
      "n1",
      "--iat",
      "1700000000",
    ][:],
  )
  assert_eq(pres_res.exit_code, 0)

  let verify_res = run_cli_args(
    [
      "verify",
      pres_res.stdout,
      "--issuer-jwk",
      iss_pub,
      "--require-kb",
      "--aud",
      "https://rp.example",
      "--nonce",
      "n1",
      "--json",
    ][:],
  )
  assert_eq(verify_res.exit_code, 0)
  assert_true(verify_res.stdout.contains("\"given_name\": \"Alice\""))
  assert_false(verify_res.stdout.contains("alice@example.com"))

  let audit_res = run_cli_args(
    ["audit", pres_res.stdout, "--strict", "--json"][:],
  )
  assert_eq(audit_res.exit_code, 0)

  let inspect_res = run_cli_args(["inspect", pres_res.stdout, "--json"][:])
  assert_eq(inspect_res.exit_code, 0)
  assert_true(inspect_res.stdout.contains("\"has_key_binding\": true"))

  let help_res = run_cli_args(["--help"][:])
  assert_eq(help_res.exit_code, 0)
  assert_true(help_res.stdout.contains("Usage:"))

  let empty_res = run_cli_args([][:])
  assert_eq(empty_res.exit_code, 2)

  let bad_cmd = run_cli_args(["typo"][:])
  assert_eq(bad_cmd.exit_code, 2)
}
