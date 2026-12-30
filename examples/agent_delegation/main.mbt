///|
fn run_agent_delegation_demo() -> Unit raise {
  // 1. Host Orchestrator (Issuer) and AI Agent Worker (Holder) Ed25519 keys (test-only)
  let host_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\",\"kid\":\"host-ed25519\"}"[:],
  )
  let agent_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"ySg34L710eh4XvBdE980DVvFgs7cm8ATPgSfC9V4XN8\",\"kid\":\"agent-worker-1\"}"[:],
  )
  let host_signer = @jws.JwkSigner::new(host_priv)
  let host_verifier = @jws.JwkVerifier::new(host_priv.to_public())
  let agent_signer = @jws.JwkSigner::new(agent_priv)

  // 2. Host issues a single master grant SD-JWT containing scoped tool capabilities
  let grant_claims : Map[String, Json] = {
    "iss": Json::string("https://orchestrator.local"),
    "sub": Json::string("agent-worker-1"),
    "iat": Json::number(1735001000.0),
    "exp": Json::number(1735087400.0),
    "workspace_root": Json::string("/srv/projects/checkout"),
    "user_email": Json::string("owner@example.com"),
    "allowed_tools": Json::array([
      Json::string("fs.read"),
      Json::string("db.query"),
      Json::string("mail.send"),
    ]),
    "db_scope": Json::object({
      "schema": Json::string("analytics_ro"),
      "read_only": Json::boolean(true),
    }),
  }

  let frame = @sdjwt.ClaimFrame::from_claims(
    grant_claims,
    [
      "workspace_root", "user_email", "allowed_tools[0]", "allowed_tools[1]", "allowed_tools[2]",
      "db_scope.schema", "db_scope.read_only",
    ],
    decoys=1,
  )

  let master_grant = @sdjwt.issue_sd_jwt(
    grant_claims,
    frame,
    host_signer,
    hash_alg=@sdjwt.HashAlg::Sha384,
    holder_jwk=agent_priv.to_public(),
    typ="agent-grant+sd-jwt",
    salt_source=@sdjwt.SaltSource::Seeded("agent-delegation-v1"),
  )

  // 3. Agent receives the master grant once, then derives two disjoint MCP presentations
  let agent_cred = @sdjwt.HolderCredential::receive(
    master_grant.compact[:],
    host_verifier,
  )

  // Presentation A -> Filesystem MCP server (only `workspace_root` & `fs.read`)
  let fs_pres = agent_cred.present(["workspace_root", "allowed_tools[0]"], key_binding={
    signer: agent_signer,
    aud: "mcp://fs-server",
    nonce: "fs-req-01",
    iat: 1735001010L,
  })

  // Presentation B -> Database MCP server (only `db.query` & `db_scope`)
  let db_pres = agent_cred.present(
    ["allowed_tools[1]", "db_scope.schema", "db_scope.read_only"],
    key_binding={
      signer: agent_signer,
      aud: "mcp://db-server",
      nonce: "db-req-02",
      iat: 1735001020L,
    },
  )

  // 4. Verify each MCP server sees strictly minimal claims and rejects cross-service replay
  let fs_policy : @sdjwt.VerificationPolicy = {
    ..@sdjwt.VerificationPolicy::default(),
    require_key_binding: true,
    expected_aud: Some("mcp://fs-server"),
    expected_nonce: Some("fs-req-01"),
    expected_typ: Some("agent-grant+sd-jwt"),
    now: Some(1735001030L),
  }
  let fs_verified = @sdjwt.verify_presentation(
    fs_pres[:],
    host_verifier,
    policy=fs_policy,
  )

  let db_policy : @sdjwt.VerificationPolicy = {
    ..@sdjwt.VerificationPolicy::default(),
    require_key_binding: true,
    expected_aud: Some("mcp://db-server"),
    expected_nonce: Some("db-req-02"),
    expected_typ: Some("agent-grant+sd-jwt"),
    now: Some(1735001030L),
  }
  let db_verified = @sdjwt.verify_presentation(
    db_pres[:],
    host_verifier,
    policy=db_policy,
  )

  // Array positions change as undisclosed elements are removed. Check the
  // requested permission by name rather than assuming an issuance-time index.
  guard fs_verified.check_claim("allowed_tools", ContainsString("fs.read")) &&
    fs_verified.check_claim(
      "workspace_root",
      StringEquals("/srv/projects/checkout"),
    ) else {
    fail("missing permission to read the checkout workspace")
  }
  guard db_verified.check_claim("allowed_tools", ContainsString("db.query")) &&
    db_verified.check_claim("db_scope.schema", StringEquals("analytics_ro")) &&
    db_verified.check_claim("db_scope.read_only", IsTrue) else {
    fail("missing permission to query the read-only analytics schema")
  }
  if fs_verified.check_claim("allowed_tools", ContainsString("db.query")) ||
    db_verified.check_claim("allowed_tools", ContainsString("fs.read")) ||
    fs_verified.check_claim("allowed_tools", ContainsString("mail.send")) ||
    db_verified.check_claim("allowed_tools", ContainsString("mail.send")) {
    fail("an unrelated tool permission was disclosed")
  }
  if fs_verified.processed_payload.contains("user_email") ||
    db_verified.processed_payload.contains("user_email") {
    fail("sensitive user_email leaked to an MCP tool server")
  }
  guard fs_verified.require_path("db_scope") is Object(scope) &&
    scope.is_empty() &&
    !db_verified.processed_payload.contains("workspace_root") else {
    fail("service-specific scope leaked to another MCP server")
  }

  // Replaying Filesystem presentation to Database MCP server MUST fail on aud/nonce!
  let mut replay_blocked = false
  try {
    let _ = @sdjwt.verify_presentation(
      fs_pres[:],
      host_verifier,
      policy=db_policy,
    )
  } catch {
    @sdjwt.InvalidKbClaim(_) => replay_blocked = true
    _ => ()
  }
  if !replay_blocked {
    fail("cross-audience replay should have been rejected")
  }

  println(
    "=== AI Agent / MCP Minimal-Privilege Delegation (EdDSA / SHA-384) ===",
  )
  println(
    "FS Server disclosed claims (" +
    fs_verified.disclosed_count.to_string() +
    "):",
  )
  println(Json::object(fs_verified.processed_payload).stringify(indent=2))
  println(
    "DB Server disclosed claims (" +
    db_verified.disclosed_count.to_string() +
    "):",
  )
  println(Json::object(db_verified.processed_payload).stringify(indent=2))
  println(
    "Tool and scope checks passed. Neither presentation grants mail.send.",
  )
  println("Cross-audience replay blocked: " + replay_blocked.to_string())
}

///|
fn main {
  run_agent_delegation_demo() catch {
    err => {
      eprintln("Agent delegation demo failed: " + err.to_string())
      @env.exit(1)
    }
  }
}
