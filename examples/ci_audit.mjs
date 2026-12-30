// End-to-end CLI example. These public fixture keys and the fixed seed are
// for reproducible local tests only. All token processing is done by MoonBit.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const cwd = fileURLToPath(new URL("../", import.meta.url));
const target = process.argv[2] ?? "js";
assert.ok(["js", "wasm", "wasm-gc"].includes(target), "Use js, wasm or wasm-gc");
execFileSync("moon", ["build", "--release", "--target", target, "cmd/main"], { cwd, stdio: "inherit" });
const runner = target === "js" ? process.execPath : "moonrun";
const artifact = "_build/" + target + "/release/build/cmd/main/main." + (target === "js" ? "js" : "wasm");

function run(args, expectedExit) {
  const result = spawnSync(runner, [artifact, ...args], { cwd, encoding: "utf8" });
  if (result.error) throw result.error;
  assert.equal(result.status, expectedExit, args[0] + " returned an unexpected exit code");
  return result.stdout.trim();
}

function issue(typ) {
  return run([
    "issue", "--typ", typ, "--seed", "ci-audit", "--decoys", "1",
    "--issuer-jwk", '{"kty":"EC","crv":"P-256","d":"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE"}',
    "--holder-jwk", '{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}',
    "--claims", '{"iss":"https://issuer.example","email":"alice@example.com"}',
    "--disclose", "email",
  ], 0);
}

const clean = issue("example+sd-jwt");
const warning = issue("JWT");
const audit = (token, code, ...flags) =>
  JSON.parse(run(["audit", token, "--summary", ...flags], code));
assert.deepEqual(audit(clean, 0, "--strict"), {
  error_count: 0, warning_count: 0, disclosed_count: 1, findings: [],
});
console.log("PASS   explicit type accepted (strict exit 0)");
const report = audit(warning, 0);
assert.deepEqual(report.findings, [{ severity: "warning", code: "RFC9901-S9.11-GENERIC-TYP" }]);
assert.deepEqual(audit(warning, 1, "--strict"), report);
console.log("BLOCK  generic JWT type flagged (normal exit 0, strict exit 1)");
const duplicate = clean + clean.split("~")[1] + "~";
const error = audit(duplicate, 1);
assert.ok(error.findings.some(f => f.code === "RFC9901-S7.1-DUPLICATE-DIGEST"));
assert.equal(error.warning_count, 0);
console.log("BLOCK  duplicate disclosure rejected (normal exit 1)");
