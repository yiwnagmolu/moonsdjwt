///|
pub(all) struct CliOutcome {
  exit_code : Int32
  stdout : String
  stderr : String
}

///|
let cli_version : String = "moonsdjwt 0.1.10"

///|
fn usage_text() -> String {
  "Usage:\n" +
  "  moonsdjwt --version\n" +
  "  moonsdjwt inspect <sd-jwt-or-json> [--signature-index <n>] [--json]\n" +
  "  moonsdjwt audit <sd-jwt-or-json> [--signature-index <n>] [--strict] [--json] [--summary]\n" +
  "    --summary emits JSON with counts and finding codes only. --json alone includes claim values and salts.\n" +
  "  moonsdjwt verify <sd-jwt-or-json> --issuer-jwk <jwk-or-jwks-json> [--signature-index <n>] [--require-kb] [--holder-jwk <jwk-or-jwks-json>] [--aud <aud>] [--nonce <nonce>] [--typ <typ>] [--now <epoch> [--leeway <seconds>] [--kb-max-age <seconds>]] [--require-claim <name>] [--require-path <path>] [--require-true <path>] [--require-string <path> <value>] [--require-member <path> <value>] [--json]\n" +
  "    --aud, --nonce, --holder-jwk, --holder-jwks or --kb-max-age require a KB-JWT.\n" +
  "  moonsdjwt issue --claims <json> --issuer-jwk <private-jwk-json> [--disclose <comma-paths>] [--decoys <n>] [--holder-jwk <public-jwk-json>] [--alg <ES256|EdDSA|HS256|HS384|HS512>] [--hash <sha-256|sha-384|sha-512>] [--typ <typ>] [--seed <seed>] [--format <compact|flattened|general>] [--json]\n" +
  "    Repeat --disclose to combine paths. All paths must match the supplied claims.\n" +
  "  moonsdjwt preview <sd-jwt-or-json> [--select <comma-paths>] [--max-disclosures <n>] [--issuer-jwk <jwk-or-jwks-json>] [--json]\n" +
  "  moonsdjwt present <sd-jwt-or-json> [--select <comma-paths>] [--max-disclosures <n>] [--issuer-jwk <jwk-or-jwks-json>] [--holder-jwk <private-jwk-json> --aud <aud> --nonce <nonce> --iat <epoch> --alg <alg>] [--format <compact|flattened|general>] [--json]\n" +
  "    --max-disclosures counts unique disclosures including required parents. Cleartext claims are excluded.\n" +
  "    preview and present check the issuer signature only when --issuer-jwk or --issuer-jwks is supplied.\n"
}

///|
fn parse_nonnegative_flag(
  v : String,
  flag : String,
) -> Result[Int32, CliOutcome] {
  match parse_int64_str(v) {
    Some(n) if n >= 0L && n <= 2147483647L => Ok(n.to_int())
    _ =>
      Err({
        exit_code: 2,
        stdout: "",
        stderr: "Invalid non-negative integer for " + flag + ": " + v + "\n",
      })
  }
}

///|
fn parse_verifier_json(
  raw : String,
  flag : String,
) -> Result[&@jws.Verifier, CliOutcome] {
  let j = @json.parse(raw[:], reject_duplicate_keys=true) catch {
    err =>
      return Err({
        exit_code: 2,
        stdout: "",
        stderr: "Invalid " + flag + " JSON: " + err.to_string(),
      })
  }
  match j {
    Object(m) if m.contains("keys") => {
      let jwks = @jws.JwksVerifier::from_json(j) catch {
        err =>
          return Err({
            exit_code: 2,
            stdout: "",
            stderr: "Invalid " + flag + " JWKS: " + err.to_string(),
          })
      }
      Ok(jwks)
    }
    _ => {
      let jwk = @jws.PublicJwk::from_json(j) catch {
        err =>
          return Err({
            exit_code: 2,
            stdout: "",
            stderr: "Invalid " + flag + ": " + err.to_string(),
          })
      }
      Ok(@jws.JwkVerifier::new(jwk))
    }
  }
}

///|
fn render_presentation_format(
  pres : @sdjwt.SdJwtPresentation,
  format_str : String,
) -> Result[(String, Json?), CliOutcome] {
  match format_str {
    "compact" => Ok((pres.to_compact(), None))
    "flattened" => {
      let j = pres.to_flattened_jws_json() catch {
        err =>
          return Err({
            exit_code: 1,
            stdout: "",
            stderr: "Flattened JSON serialization failed: " + err.to_string(),
          })
      }
      Ok((j.stringify(indent=2), Some(j)))
    }
    "general" => {
      let j = pres.to_general_jws_json() catch {
        err =>
          return Err({
            exit_code: 1,
            stdout: "",
            stderr: "General JSON serialization failed: " + err.to_string(),
          })
      }
      Ok((j.stringify(indent=2), Some(j)))
    }
    other =>
      Err({
        exit_code: 2,
        stdout: "",
        stderr: "Invalid --format '" +
        other +
        "' (expected compact, flattened, or general)\n" +
        usage_text(),
      })
  }
}

///|
fn parse_int64_str(s : String) -> Int64? {
  // Preserve the CLI's decimal grammar while checking overflow before narrowing.
  let start = if s.has_prefix("-") { 1 } else { 0 }
  for ch in s.clamped_view(start~, end=s.length()) {
    if ch < '0' || ch > '9' {
      return None
    }
  }
  Some(@string.parse_int64(s[:])) catch {
    _ => None
  }
}

///|
fn take_flag_value(
  args : ArrayView[String],
  idx : Int32,
  flag : String,
) -> Result[(String, Int32), CliOutcome] {
  if idx + 1 >= args.length() {
    Err({
      exit_code: 2,
      stdout: "",
      stderr: "Missing value for flag " + flag + "\n" + usage_text(),
    })
  } else {
    Ok((args[idx + 1], idx + 2))
  }
}

///|
fn cmd_inspect(args : ArrayView[String]) -> CliOutcome {
  let mut token : String? = None
  let mut signature_index = 0
  let mut as_json = false
  let mut i = 1
  while i < args.length() {
    let arg = args[i]
    if arg == "--json" {
      as_json = true
      i += 1
    } else if arg == "--signature-index" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          match parse_nonnegative_flag(v, arg) {
            Ok(idx) => signature_index = idx
            Err(e) => return e
          }
          i = next
        }
        Err(e) => return e
      }
    } else if arg.has_prefix("-") {
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Unknown flag: " + arg + "\n" + usage_text(),
      }
    } else if token is None {
      token = Some(arg)
      i += 1
    } else {
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Unexpected positional argument: " + arg + "\n" + usage_text(),
      }
    }
  }
  let tok = match token {
    Some(t) => t
    None =>
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Missing SD-JWT input\n" + usage_text(),
      }
  }
  let report = @sdjwt.audit_token(tok[:], signature_index~) catch {
    err =>
      return { exit_code: 1, stdout: "", stderr: "Error: " + err.to_string(), }
  }
  if as_json {
    { exit_code: 0, stdout: report.to_json().stringify(indent=2), stderr: "", }
  } else {
    let sb = StringBuilder()
    sb.write_string("Format: " + report.format + "\n")
    sb.write_string("Issuer alg: " + report.issuer_alg + "\n")
    match report.issuer_typ {
      Some(t) => sb.write_string("Issuer typ: " + t + "\n")
      None => ()
    }
    sb.write_string("Hash alg (_sd_alg): " + report.sd_alg.name() + "\n")
    sb.write_string(
      "Disclosures: " +
      report.disclosed_count.to_string() +
      " disclosed / " +
      report.total_embedded_digests.to_string() +
      " embedded\n",
    )
    sb.write_string("Disclosed paths: ")
    if report.disclosures.is_empty() {
      sb.write_string("(none)\n")
    } else {
      for idx, entry in report.disclosures {
        if idx > 0 {
          sb.write_string(", ")
        }
        sb.write_string(entry.path)
      }
      sb.write_string("\n")
    }
    sb.write_string("Key Binding: " + report.has_key_binding.to_string() + "\n")
    sb.write_string("Processed Payload:\n")
    sb.write_string(Json::object(report.processed_payload).stringify(indent=2))
    { exit_code: 0, stdout: sb.to_string(), stderr: "", }
  }
}

///|
// Only emit fields derived from counts and internal finding codes. In
// particular, messages and JOSE header strings can contain input data.
fn audit_summary(report : @sdjwt.AuditReport) -> Json {
  let mut errors = 0
  let mut warnings = 0
  let findings : Array[Json] = []
  for finding in report.findings {
    match finding.severity {
      Error => errors += 1
      Warning => warnings += 1
      Info => ()
    }
    findings.push(
      Json::object({
        "severity": Json::string(finding.severity.label()),
        "code": Json::string(finding.code),
      }),
    )
  }
  Json::object({
    "error_count": Json::number(errors.to_double()),
    "warning_count": Json::number(warnings.to_double()),
    "disclosed_count": Json::number(report.disclosed_count.to_double()),
    "findings": Json::array(findings),
  })
}

///|
fn cmd_audit(args : ArrayView[String]) -> CliOutcome {
  let summary = args.contains("--summary")
  let outcome = run_audit(args, summary)
  if summary && !outcome.stderr.is_empty() {
    let message = if outcome.exit_code == 2 {
      "Invalid audit arguments\n"
    } else {
      "Could not parse or audit input\n"
    }
    return { ..outcome, stderr: message, }
  }
  outcome
}

///|
fn run_audit(args : ArrayView[String], summary : Bool) -> CliOutcome {
  let mut token : String? = None
  let mut signature_index = 0
  let mut strict = false
  let mut as_json = false
  let mut i = 1
  while i < args.length() {
    let arg = args[i]
    if arg == "--strict" {
      strict = true
      i += 1
    } else if arg == "--summary" {
      i += 1
    } else if arg == "--json" {
      as_json = true
      i += 1
    } else if arg == "--signature-index" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          match parse_nonnegative_flag(v, arg) {
            Ok(idx) => signature_index = idx
            Err(e) => return e
          }
          i = next
        }
        Err(e) => return e
      }
    } else if arg.has_prefix("-") {
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Unknown flag: " + arg + "\n" + usage_text(),
      }
    } else if token is None {
      token = Some(arg)
      i += 1
    } else {
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Unexpected positional argument: " + arg + "\n" + usage_text(),
      }
    }
  }
  let tok = match token {
    Some(t) => t
    None =>
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Missing SD-JWT input\n" + usage_text(),
      }
  }
  let report = @sdjwt.audit_token(tok[:], signature_index~) catch {
    err =>
      return { exit_code: 1, stdout: "", stderr: "Error: " + err.to_string(), }
  }
  let failed = report.has_errors() || (strict && report.has_warnings())
  let code = if failed { 1 } else { 0 }
  if summary {
    {
      exit_code: code,
      stdout: audit_summary(report).stringify(indent=2),
      stderr: "",
    }
  } else if as_json {
    {
      exit_code: code,
      stdout: report.to_json().stringify(indent=2),
      stderr: "",
    }
  } else {
    let sb = StringBuilder()
    sb.write_string(
      "Audit summary: " +
      (if failed { "FAILED" } else { "PASS" }) +
      " (" +
      report.findings.length().to_string() +
      " findings)\n",
    )
    for f in report.findings {
      sb.write_string(
        "- [" + f.severity.label() + "] " + f.code + ": " + f.message + "\n",
      )
    }
    { exit_code: code, stdout: sb.to_string(), stderr: "", }
  }
}

///|
fn cmd_verify(args : ArrayView[String]) -> CliOutcome {
  let mut token : String? = None
  let mut signature_index = 0
  let mut issuer_jwk_str : String? = None
  let mut holder_jwk_str : String? = None
  let mut require_kb = false
  let mut expected_aud : String? = None
  let mut expected_nonce : String? = None
  let mut expected_typ : String? = None
  let mut now : Int64? = None
  let mut kb_max_age : Int64? = None
  let mut leeway : Int64? = None
  let required_claims : Array[String] = []
  let path_checks : Array[(String, @sdjwt.ClaimCheck)] = []
  let mut as_json = false
  let mut i = 1
  while i < args.length() {
    let arg = args[i]
    if arg == "--require-kb" {
      require_kb = true
      i += 1
    } else if arg == "--json" {
      as_json = true
      i += 1
    } else if arg == "--signature-index" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          match parse_nonnegative_flag(v, arg) {
            Ok(idx) => signature_index = idx
            Err(e) => return e
          }
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--issuer-jwk" || arg == "--issuer-jwks" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          issuer_jwk_str = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--holder-jwk" || arg == "--holder-jwks" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          holder_jwk_str = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--aud" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          expected_aud = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--nonce" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          expected_nonce = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--typ" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          expected_typ = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--now" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          match parse_int64_str(v) {
            Some(n) => now = Some(n)
            None =>
              return {
                exit_code: 2,
                stdout: "",
                stderr: "Invalid integer for --now: " + v + "\n",
              }
          }
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--kb-max-age" || arg == "--leeway" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          match parse_int64_str(v) {
            Some(n) if n >= 0L =>
              if arg == "--leeway" {
                leeway = Some(n)
              } else {
                kb_max_age = Some(n)
              }
            _ =>
              return {
                exit_code: 2,
                stdout: "",
                stderr: "Invalid non-negative integer for " +
                arg +
                ": " +
                v +
                "\n",
              }
          }
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--require-string" || arg == "--require-member" {
      if i + 2 >= args.length() ||
        args[i + 1].has_prefix("--") ||
        args[i + 2].has_prefix("--") {
        return {
          exit_code: 2,
          stdout: "",
          stderr: "Expected " + arg + " <path> <value>\n",
        }
      }
      let expected = args[i + 2]
      let check : @sdjwt.ClaimCheck = if arg == "--require-string" {
        StringEquals(expected)
      } else {
        ContainsString(expected)
      }
      path_checks.push((args[i + 1], check))
      i += 3
    } else if arg == "--require-claim" ||
      arg == "--require-path" ||
      arg == "--require-true" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          if arg == "--require-claim" {
            required_claims.push(v)
          } else {
            path_checks.push(
              (v, if arg == "--require-true" { IsTrue } else { Present }),
            )
          }
          i = next
        }
        Err(e) => return e
      }
    } else if arg.has_prefix("-") {
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Unknown flag: " + arg + "\n" + usage_text(),
      }
    } else if token is None {
      token = Some(arg)
      i += 1
    } else {
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Unexpected argument: " + arg + "\n" + usage_text(),
      }
    }
  }
  let tok = match token {
    Some(t) => t
    None =>
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Missing SD-JWT input\n" + usage_text(),
      }
  }
  if (kb_max_age is Some(_) || leeway is Some(_)) && now is None {
    let flag = if kb_max_age is Some(_) { "--kb-max-age" } else { "--leeway" }
    return {
      exit_code: 2,
      stdout: "",
      stderr: flag + " requires --now <epoch>\n",
    }
  }
  let jwk_raw = match issuer_jwk_str {
    Some(s) => s
    None =>
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Missing required --issuer-jwk\n" + usage_text(),
      }
  }
  let issuer_verifier = match parse_verifier_json(jwk_raw, "--issuer-jwk") {
    Ok(v) => v
    Err(e) => return e
  }
  let holder_verifier : &@jws.Verifier? = match holder_jwk_str {
    Some(raw) =>
      match parse_verifier_json(raw, "--holder-jwk") {
        Ok(v) => Some(v)
        Err(e) => return e
      }
    None => None
  }
  let policy : @sdjwt.VerificationPolicy = {
    ..@sdjwt.VerificationPolicy::default(),
    require_key_binding: require_kb ||
    kb_max_age is Some(_) ||
    expected_aud is Some(_) ||
    expected_nonce is Some(_) ||
    holder_verifier is Some(_),
    expected_aud,
    expected_nonce,
    expected_typ,
    now,
    kb_max_age_seconds: kb_max_age,
    leeway_seconds: leeway.unwrap_or(0L),
    required_claims,
  }
  let verified = @sdjwt.verify_auto_presentation(
    tok[:],
    issuer_verifier,
    signature_index~,
    policy~,
    holder_verifier?,
  ) catch {
    err =>
      return {
        exit_code: 1,
        stdout: "",
        stderr: "Verification failed: " + err.to_string(),
      }
  }
  for (path, check) in path_checks {
    let matches = verified.check_claim(path, check) catch {
      @sdjwt.InvalidClaimPath(reason) =>
        return {
          exit_code: 2,
          stdout: "",
          stderr: "Invalid claim path: " + reason,
        }
      err =>
        return {
          exit_code: 1,
          stdout: "",
          stderr: "Verification failed: " + err.to_string(),
        }
    }
    if !matches {
      let reason = match check {
        Present => "missing claim"
        IsTrue => "expected boolean true"
        StringEquals(_) => "string mismatch"
        ContainsString(_) => "required string member not found"
      }
      return {
        exit_code: 1,
        stdout: "",
        stderr: "Verification failed: " + reason + " at " + path,
      }
    }
  }
  if as_json {
    let out = Json::object({
      "valid": Json::boolean(true),
      "issuer_alg": Json::string(verified.issuer_alg),
      "sd_alg": Json::string(verified.sd_alg.name()),
      "key_binding_verified": Json::boolean(verified.key_binding_verified),
      "disclosed_count": Json::number(verified.disclosed_count.to_double()),
      "processed_payload": Json::object(verified.processed_payload),
    })
    { exit_code: 0, stdout: out.stringify(indent=2), stderr: "", }
  } else {
    {
      exit_code: 0,
      stdout: Json::object(verified.processed_payload).stringify(indent=2),
      stderr: "",
    }
  }
}

///|
fn cmd_issue(args : ArrayView[String]) -> CliOutcome {
  let mut claims_str : String? = None
  let mut issuer_jwk_str : String? = None
  let mut holder_jwk_str : String? = None
  let disclosure_paths : Array[String] = []
  let mut decoys = 0
  let mut alg_opt : String? = None
  let mut hash_str = "sha-256"
  let mut typ_opt : String? = None
  let mut seed_opt : String? = None
  let mut format_str = "compact"
  let mut as_json = false
  let mut i = 1
  while i < args.length() {
    let arg = args[i]
    if arg == "--json" {
      as_json = true
      i += 1
    } else if arg == "--claims" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          claims_str = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--issuer-jwk" || arg == "--issuer-jwks" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          issuer_jwk_str = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--holder-jwk" || arg == "--holder-jwks" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          holder_jwk_str = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--disclose" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          for part in v.split(",") {
            let path = part.trim().to_owned()
            if path.is_empty() || path.has_prefix("--") {
              return {
                exit_code: 2,
                stdout: "",
                stderr: "Invalid --disclose: expected a non-empty claim path\n",
              }
            }
            disclosure_paths.push(path)
          }
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--decoys" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          match parse_nonnegative_flag(v, arg) {
            Ok(n) => decoys = n
            Err(e) => return e
          }
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--alg" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          alg_opt = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--hash" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          hash_str = v
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--typ" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          typ_opt = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--seed" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          seed_opt = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--format" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          format_str = v
          i = next
        }
        Err(e) => return e
      }
    } else {
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Unknown flag: " + arg + "\n" + usage_text(),
      }
    }
  }
  let claims_raw = match claims_str {
    Some(c) => c
    None =>
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Missing required --claims\n" + usage_text(),
      }
  }
  let issuer_raw = match issuer_jwk_str {
    Some(s) => s
    None =>
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Missing required --issuer-jwk\n" + usage_text(),
      }
  }
  let claims_json = @json.parse(claims_raw[:], reject_duplicate_keys=true) catch {
    err =>
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Invalid --claims JSON: " + err.to_string(),
      }
  }
  let claims_map = match claims_json {
    Object(m) => m
    _ =>
      return {
        exit_code: 2,
        stdout: "",
        stderr: "--claims must be a JSON object",
      }
  }
  let priv_jwk = @jws.PrivateJwk::parse(issuer_raw[:]) catch {
    err =>
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Invalid --issuer-jwk: " + err.to_string(),
      }
  }
  let signer = @jws.JwkSigner::new(priv_jwk, alg?=alg_opt) catch {
    err =>
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Invalid --alg / --issuer-jwk: " + err.to_string(),
      }
  }
  let holder_jwk : @jws.PublicJwk? = match holder_jwk_str {
    Some(raw) => {
      let hk = @jws.PublicJwk::parse(raw[:]) catch {
        err =>
          return {
            exit_code: 2,
            stdout: "",
            stderr: "Invalid --holder-jwk: " + err.to_string(),
          }
      }
      Some(hk)
    }
    None => None
  }
  let hash_alg = @sdjwt.HashAlg::from_name(hash_str) catch {
    err =>
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Invalid --hash: " + err.to_string(),
      }
  }
  let frame = @sdjwt.ClaimFrame::from_claims(
    claims_map,
    disclosure_paths,
    decoys~,
  ) catch {
    err =>
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Invalid --disclose: " + err.to_string(),
      }
  }
  let salt_source : @sdjwt.SaltSource = match seed_opt {
    Some(s) => @sdjwt.Seeded(s)
    None => @sdjwt.Random
  }
  if format_str != "compact" &&
    format_str != "flattened" &&
    format_str != "general" {
    return {
      exit_code: 2,
      stdout: "",
      stderr: "Invalid --format '" +
      format_str +
      "' (expected compact, flattened, or general)\n" +
      usage_text(),
    }
  }
  let issued = @sdjwt.issue_sd_jwt(
    claims_map,
    frame,
    signer,
    hash_alg~,
    holder_jwk?,
    typ?=typ_opt,
    salt_source~,
  ) catch {
    err =>
      return {
        exit_code: 1,
        stdout: "",
        stderr: "Issue failed: " + err.to_string(),
      }
  }
  let (rendered, json_payload_opt) = match
    render_presentation_format(issued.to_presentation(), format_str) {
    Ok(r) => r
    Err(e) => return e
  }
  if as_json {
    let out_obj : Map[String, Json] = {
      "format": Json::string(format_str),
      "disclosures_count": Json::number(issued.disclosures.length().to_double()),
      "sd_alg": Json::string(issued.sd_alg.name()),
    }
    match json_payload_opt {
      Some(j) => out_obj["jws_json"] = j
      None => out_obj["sd_jwt"] = Json::string(issued.compact)
    }
    {
      exit_code: 0,
      stdout: Json::object(out_obj).stringify(indent=2),
      stderr: "",
    }
  } else {
    { exit_code: 0, stdout: rendered, stderr: "", }
  }
}

///|
fn render_preview(
  preview : @sdjwt.PresentationPreview,
  verified : Bool,
  as_json : Bool,
) -> CliOutcome {
  let paths = Json::array(preview.disclosed_paths.map(Json::string))
  let automatic = Json::array(preview.automatic_paths.map(Json::string))
  let payload = Json::object(preview.processed_payload)
  let output = if as_json {
    Json::object({
      "issuer_signature_verified": Json::boolean(verified),
      "disclosed_count": Json::number(
        preview.disclosed_paths.length().to_double(),
      ),
      "disclosed_paths": paths,
      "automatic_paths": automatic,
      "processed_payload": payload,
    }).stringify(indent=2)
  } else {
    "Issuer signature: " +
    (if verified { "verified" } else { "NOT CHECKED" }) +
    "\nDisclosed paths: " +
    paths.stringify() +
    "\nAutomatically included parents: " +
    automatic.stringify() +
    "\nVisible payload (including cleartext):\n" +
    payload.stringify(indent=2)
  }
  { exit_code: 0, stdout: output, stderr: "", }
}

///|
fn cmd_present(args : ArrayView[String]) -> CliOutcome {
  let preview_only = args[0] == "preview"
  let mut max_disclosures : Int32? = None
  let mut token : String? = None
  let selected : Array[String] = []
  let mut issuer_jwk_str : String? = None
  let mut holder_jwk_str : String? = None
  let mut aud_opt : String? = None
  let mut nonce_opt : String? = None
  let mut iat_opt : Int64? = None
  let mut alg_opt : String? = None
  let mut format_str = "compact"
  let mut as_json = false
  let mut i = 1
  while i < args.length() {
    let arg = args[i]
    if arg == "--json" {
      as_json = true
      i += 1
    } else if arg == "--max-disclosures" {
      if max_disclosures is Some(_) {
        return {
          exit_code: 2,
          stdout: "",
          stderr: "Use --max-disclosures only once\n",
        }
      }
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          match parse_nonnegative_flag(v, arg) {
            Ok(n) => max_disclosures = Some(n)
            Err(e) => return e
          }
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--select" {
      if !selected.is_empty() {
        return {
          exit_code: 2,
          stdout: "",
          stderr: "Use one --select with comma-separated paths\n",
        }
      }
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          for part in v.split(",") {
            let path = part.trim().to_owned()
            if path.is_empty() || path.has_prefix("--") {
              return {
                exit_code: 2,
                stdout: "",
                stderr: "Invalid --select: expected a non-empty path\n",
              }
            }
            selected.push(path)
          }
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--issuer-jwk" || arg == "--issuer-jwks" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          issuer_jwk_str = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if preview_only && arg.has_prefix("-") {
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Unsupported option for preview: " + arg + "\n",
      }
    } else if arg == "--holder-jwk" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          holder_jwk_str = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--aud" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          aud_opt = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--nonce" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          nonce_opt = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--iat" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          match parse_int64_str(v) {
            Some(n) => iat_opt = Some(n)
            None =>
              return {
                exit_code: 2,
                stdout: "",
                stderr: "Invalid integer for --iat: " + v + "\n",
              }
          }
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--alg" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          alg_opt = Some(v)
          i = next
        }
        Err(e) => return e
      }
    } else if arg == "--format" {
      match take_flag_value(args, i, arg) {
        Ok((v, next)) => {
          format_str = v
          i = next
        }
        Err(e) => return e
      }
    } else if arg.has_prefix("-") {
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Unknown flag: " + arg + "\n" + usage_text(),
      }
    } else if token is None {
      token = Some(arg)
      i += 1
    } else {
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Unexpected argument: " + arg + "\n" + usage_text(),
      }
    }
  }
  let tok = match token {
    Some(t) => t
    None =>
      return {
        exit_code: 2,
        stdout: "",
        stderr: "Missing SD-JWT input\n" + usage_text(),
      }
  }
  if holder_jwk_str is None &&
    (
      aud_opt is Some(_) ||
      nonce_opt is Some(_) ||
      iat_opt is Some(_) ||
      alg_opt is Some(_)
    ) {
    return {
      exit_code: 2,
      stdout: "",
      stderr: "Key binding options require --holder-jwk\n",
    }
  }
  let cred = try {
    match issuer_jwk_str {
      None => @sdjwt.HolderCredential::from_unverified(tok[:])
      Some(raw) =>
        match parse_verifier_json(raw, "--issuer-jwk") {
          Ok(verifier) => @sdjwt.HolderCredential::receive(tok[:], verifier)
          Err(e) => return e
        }
    }
  } catch {
    err =>
      return {
        exit_code: 1,
        stdout: "",
        stderr: "Invalid credential: " + err.to_string(),
      }
  }
  let prepared = if preview_only || max_disclosures is Some(_) {
    let plan = cred.prepare(selected) catch {
      err =>
        return {
          exit_code: 1,
          stdout: "",
          stderr: "Cannot prepare presentation: " + err.to_string(),
        }
    }
    let count = plan.preview.disclosed_paths.length()
    if max_disclosures is Some(limit) && count > limit {
      return {
        exit_code: 1,
        stdout: "",
        stderr: "Selection requires \{count} disclosures including parents, exceeding --max-disclosures \{limit}\n",
      }
    }
    if preview_only {
      return render_preview(plan.preview, issuer_jwk_str is Some(_), as_json)
    }
    Some(plan)
  } else {
    None
  }
  let kb_req : @sdjwt.KeyBindingRequest? = match holder_jwk_str {
    None => None
    Some(raw) => {
      let priv_jwk = @jws.PrivateJwk::parse(raw[:]) catch {
        err =>
          return {
            exit_code: 2,
            stdout: "",
            stderr: "Invalid --holder-jwk: " + err.to_string(),
          }
      }
      let signer = @jws.JwkSigner::new(priv_jwk, alg?=alg_opt) catch {
        err =>
          return {
            exit_code: 2,
            stdout: "",
            stderr: "Invalid --holder-jwk / --alg: " + err.to_string(),
          }
      }
      let aud = match aud_opt {
        Some(a) => a
        None =>
          return {
            exit_code: 2,
            stdout: "",
            stderr: "--aud is required when --holder-jwk is supplied",
          }
      }
      let nonce = match nonce_opt {
        Some(n) => n
        None =>
          return {
            exit_code: 2,
            stdout: "",
            stderr: "--nonce is required when --holder-jwk is supplied",
          }
      }
      let iat = iat_opt.unwrap_or((@env.now() / 1000UL).reinterpret_as_int64())
      Some({ signer, aud, nonce, iat, })
    }
  }
  if format_str != "compact" &&
    format_str != "flattened" &&
    format_str != "general" {
    return {
      exit_code: 2,
      stdout: "",
      stderr: "Invalid --format '" +
      format_str +
      "' (expected compact, flattened, or general)\n" +
      usage_text(),
    }
  }
  let out_pres = try {
    match prepared {
      Some(plan) => plan.present_to_presentation(key_binding?=kb_req)
      None => cred.present_to_presentation(selected, key_binding?=kb_req)
    }
  } catch {
    err =>
      return {
        exit_code: 1,
        stdout: "",
        stderr: "Present failed: " + err.to_string(),
      }
  }
  let (rendered, json_payload_opt) = match
    render_presentation_format(out_pres, format_str) {
    Ok(r) => r
    Err(e) => return e
  }
  if as_json {
    let pres_val = match json_payload_opt {
      Some(j) => j
      None => Json::string(rendered)
    }
    {
      exit_code: 0,
      stdout: Json::object({
        "format": Json::string(format_str),
        "presentation": pres_val,
      }).stringify(indent=2),
      stderr: "",
    }
  } else {
    { exit_code: 0, stdout: rendered, stderr: "", }
  }
}

///|
#cfg(target="js")
let command_index : Int32 = 2

///|
#cfg(not(target="js"))
let command_index : Int32 = 1

///|
pub fn run_cli_args(args : ArrayView[String]) -> CliOutcome {
  if args.is_empty() {
    return { exit_code: 2, stdout: "", stderr: usage_text(), }
  }
  match args[0] {
    "-h" | "--help" | "help" =>
      { exit_code: 0, stdout: usage_text(), stderr: "", }
    "-V" | "--version" | "version" =>
      { exit_code: 0, stdout: cli_version, stderr: "", }
    "inspect" => cmd_inspect(args)
    "audit" => cmd_audit(args)
    "verify" => cmd_verify(args)
    "issue" => cmd_issue(args)
    "preview" | "present" => cmd_present(args)
    other =>
      {
        exit_code: 2,
        stdout: "",
        stderr: "Unknown subcommand: " + other + "\n" + usage_text(),
      }
  }
}

///|
fn main {
  let raw = @env.args()
  let cli_args : ArrayView[String] = if raw.length() > command_index {
    raw[command_index:]
  } else {
    [][:]
  }
  let outcome = run_cli_args(cli_args)
  if !outcome.stdout.is_empty() {
    println(outcome.stdout)
  }
  if !outcome.stderr.is_empty() {
    eprintln(outcome.stderr)
  }
  if outcome.exit_code != 0 {
    @env.exit(outcome.exit_code)
  }
}
