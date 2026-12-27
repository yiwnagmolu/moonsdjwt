import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..");

function runCli(runner, artifact, args, expectedExit = 0) {
  const res = spawnSync(runner, [artifact, ...args], {
    cwd: repoRoot,
    encoding: "utf8",
  });
  if (res.error) {
    throw res.error;
  }
  assert.equal(
    res.status,
    expectedExit,
    `Expected exit ${expectedExit} for "${args[0]}", got ${res.status}\nstdout: ${res.stdout}\nstderr: ${res.stderr}`,
  );
  return {
    stdout: res.stdout.trim(),
    stderr: res.stderr.trim(),
  };
}

function hashNodeName(sdAlg) {
  if (sdAlg === "sha-256") return "sha256";
  if (sdAlg === "sha-384") return "sha384";
  if (sdAlg === "sha-512") return "sha512";
  throw new Error(`Unsupported sdAlg: ${sdAlg}`);
}

function b64urlSha(sdAlg, data) {
  return crypto.createHash(hashNodeName(sdAlg)).update(data).digest("base64url");
}

function b64urlJson(obj) {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
}

function parseJwt(jwtStr) {
  const parts = jwtStr.split(".");
  assert.equal(parts.length, 3, "JWT must have 3 dot-separated parts");
  return {
    parts,
    signingInput: `${parts[0]}.${parts[1]}`,
    header: JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")),
    payload: JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")),
    signature: Buffer.from(parts[2], "base64url"),
  };
}

function verifyJwsWithNode(jwtStr, pubJwk) {
  const parsed = parseJwt(jwtStr);
  const key = crypto.createPublicKey({ key: pubJwk, format: "jwk" });
  const input = Buffer.from(parsed.signingInput, "ascii");
  if (parsed.header.alg === "ES256") {
    assert.equal(pubJwk.kty, "EC");
    assert.equal(pubJwk.crv, "P-256");
    return crypto.verify(
      "sha256",
      input,
      { key, dsaEncoding: "ieee-p1363" },
      parsed.signature,
    );
  }
  if (parsed.header.alg === "EdDSA") {
    assert.equal(pubJwk.kty, "OKP");
    assert.equal(pubJwk.crv, "Ed25519");
    return crypto.verify(null, input, key, parsed.signature);
  }
  throw new Error(`Unsupported JWS alg in differential test: ${parsed.header.alg}`);
}

function signJwsWithNode(header, payload, privKeyObj, alg) {
  const signingInput = `${b64urlJson(header)}.${b64urlJson(payload)}`;
  const input = Buffer.from(signingInput, "ascii");
  let sig;
  if (alg === "ES256") {
    sig = crypto.sign("sha256", input, {
      key: privKeyObj,
      dsaEncoding: "ieee-p1363",
    });
  } else if (alg === "EdDSA") {
    sig = crypto.sign(null, input, privKeyObj);
  } else {
    throw new Error(`Unsupported signing alg: ${alg}`);
  }
  return `${signingInput}.${sig.toString("base64url")}`;
}

function collectEmbeddedDigests(value, out) {
  if (Array.isArray(value)) {
    for (const item of value) {
      if (item && typeof item === "object" && !Array.isArray(item) && typeof item["..."] === "string") {
        out.add(item["..."]);
      } else {
        collectEmbeddedDigests(item, out);
      }
    }
    return;
  }
  if (value && typeof value === "object") {
    if (Array.isArray(value._sd)) {
      for (const d of value._sd) {
        if (typeof d === "string") {
          out.add(d);
        }
      }
    }
    for (const [k, v] of Object.entries(value)) {
      if (k !== "_sd" && k !== "_sd_alg") {
        collectEmbeddedDigests(v, out);
      }
    }
  }
}

function generateKeyPair(kind) {
  if (kind === "ES256") {
    const pair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    return {
      ...pair,
      pubJwk: pair.publicKey.export({ format: "jwk" }),
      privJwk: pair.privateKey.export({ format: "jwk" }),
    };
  }
  if (kind === "EdDSA") {
    const pair = crypto.generateKeyPairSync("ed25519");
    return {
      ...pair,
      pubJwk: pair.publicKey.export({ format: "jwk" }),
      privJwk: pair.privateKey.export({ format: "jwk" }),
    };
  }
  throw new Error(`Unknown key kind: ${kind}`);
}

function testMoonBitIssueAndPresentVerifiedByNode(runner, artifact) {
  const matrix = [
    { issAlg: "ES256", holdAlg: "EdDSA", sdAlg: "sha-256" },
    { issAlg: "EdDSA", holdAlg: "ES256", sdAlg: "sha-384" },
    { issAlg: "ES256", holdAlg: "ES256", sdAlg: "sha-512" },
  ];

  for (const row of matrix) {
    const issuer = generateKeyPair(row.issAlg);
    const holder = generateKeyPair(row.holdAlg);
    const claims = {
      iss: "https://diff-issuer.example",
      sub: `user-${row.sdAlg}`,
      iat: 1735100000,
      exp: 1893456000,
      given_name: "Chen",
      address: {
        city: "Shanghai",
        country: "CN",
      },
      roles: ["admin", "auditor"],
      secret: "never-disclose",
    };

    const issuedOut = runCli(runner, artifact, [
      "issue",
      "--claims",
      JSON.stringify(claims),
      "--disclose",
      "given_name,address.city,address.country,secret",
      "--disclose",
      "roles[*]",
      "--decoys",
      "2",
      "--issuer-jwk",
      JSON.stringify(issuer.privJwk),
      "--holder-jwk",
      JSON.stringify(holder.pubJwk),
      "--alg",
      row.issAlg,
      "--hash",
      row.sdAlg,
      "--typ",
      "dc+sd-jwt",
    ]);

    const selection = [
      issuedOut.stdout,
      "--select",
      "given_name,address.city,roles[1]",
      "--max-disclosures",
      "3",
      "--issuer-jwk",
      JSON.stringify(issuer.pubJwk),
    ];
    const preview = JSON.parse(runCli(runner, artifact, ["preview", ...selection, "--json"]).stdout);
    assert.equal(preview.issuer_signature_verified, true);
    assert.equal(preview.disclosed_count, 3);
    assert.deepEqual(preview.automatic_paths, []);
    assert.deepEqual(preview.processed_payload.roles, ["auditor"]);
    assert.deepEqual(preview.processed_payload.address, { city: "Shanghai" });
    assert.ok(!("secret" in preview.processed_payload));
    assert.ok(!("token" in preview));
    const presOut = runCli(runner, artifact, [
      "present",
      ...selection,
      "--holder-jwk",
      JSON.stringify(holder.privJwk),
      "--aud",
      "https://diff-rp.example",
      "--nonce",
      `nonce-${row.sdAlg}`,
      "--iat",
      "1735100050",
    ]);

    // Independent OpenSSL verification via Node.js crypto
    const parts = presOut.stdout.split("~");
    assert.equal(parts.length, 5, "expected issuer_jwt + 3 disclosures + kb_jwt");
    const [issJwt, d1, d2, d3, kbJwt] = parts;
    assert.ok(kbJwt.length > 0);

    assert.equal(verifyJwsWithNode(issJwt, issuer.pubJwk), true, `Node failed to verify ${row.issAlg} issuer JWT`);
    const issParsed = parseJwt(issJwt);
    assert.equal(issParsed.header.typ, "dc+sd-jwt");
    assert.equal(issParsed.payload._sd_alg, row.sdAlg);
    assert.equal(Object.hasOwn(issParsed.payload, "secret"), false);
    assert.equal(Object.hasOwn(issParsed.payload, "given_name"), false);
    assert.ok(issParsed.payload.roles.every(role => typeof role["..."] === "string"));

    const digests = new Set();
    collectEmbeddedDigests(issParsed.payload, digests);

    const disclosedValues = {};
    const disclosedArrayVals = [];
    for (const rawDisc of [d1, d2, d3]) {
      const d = b64urlSha(row.sdAlg, Buffer.from(rawDisc, "ascii"));
      assert.equal(digests.has(d), true, `Disclosure digest ${d} missing from issuer payload`);
      const arr = JSON.parse(Buffer.from(rawDisc, "base64url").toString("utf8"));
      if (arr.length === 3) {
        disclosedValues[arr[1]] = arr[2];
      } else if (arr.length === 2) {
        disclosedArrayVals.push(arr[1]);
      } else {
        assert.fail(`Unexpected disclosure tuple length ${arr.length}`);
      }
    }
    assert.deepEqual(disclosedValues, { given_name: "Chen", city: "Shanghai" });
    assert.deepEqual(disclosedArrayVals, ["auditor"]);

    // Verify sd_hash & Holder Key Binding signature independently in Node
    const presentationPrefix = `${issJwt}~${d1}~${d2}~${d3}~`;
    const expectedSdHash = b64urlSha(row.sdAlg, Buffer.from(presentationPrefix, "ascii"));
    const kbParsed = parseJwt(kbJwt);
    assert.equal(kbParsed.header.typ, "kb+jwt");
    assert.equal(kbParsed.header.alg, row.holdAlg);
    assert.equal(kbParsed.payload.aud, "https://diff-rp.example");
    assert.equal(kbParsed.payload.nonce, `nonce-${row.sdAlg}`);
    assert.equal(kbParsed.payload.sd_hash, expectedSdHash);
    assert.equal(
      verifyJwsWithNode(kbJwt, issParsed.payload.cnf.jwk),
      true,
      `Node failed to verify ${row.holdAlg} KB-JWT signature`,
    );

    // Confirm MoonBit audit agrees 100% cleanly
    const auditOut = runCli(runner, artifact, ["audit", presOut.stdout, "--strict", "--json"]);
    const auditJson = JSON.parse(auditOut.stdout);
    assert.equal(auditJson.kb_sd_hash_valid, true);
    assert.equal(auditJson.disclosed_count, 3);
    assert.deepEqual(auditJson.findings, []);
  }
}

function testNodeIssueVerifiedByMoonBitAndTamperRejection(runner, artifact) {
  const issuer = generateKeyPair("ES256");
  const holder = generateKeyPair("EdDSA");

  // Non-canonical JSON spacing inside Disclosures tests RFC 9901 §4.2.3
  // requirement that digests hash the original base64url ASCII string,
  // while using >= 128-bit salts and a decoy digest to satisfy --strict audit.
  const salt1 = crypto.randomBytes(16).toString("base64url");
  const salt2 = crypto.randomBytes(16).toString("base64url");
  const decoyDigest = b64urlSha("sha-256", crypto.randomBytes(16));
  const rawPropDisc = Buffer.from(`[ "${salt1}" ,  "department" , "security" ]`, "utf8").toString("base64url");
  const rawElemDisc = Buffer.from(`[ "${salt2}" ,   "read:logs" ]`, "utf8").toString("base64url");
  const propDigest = b64urlSha("sha-256", Buffer.from(rawPropDisc, "ascii"));
  const elemDigest = b64urlSha("sha-256", Buffer.from(rawElemDisc, "ascii"));

  const issPayload = {
    iss: "https://node-issuer.example",
    sub: "agent-01",
    iat: 1735100000,
    exp: 1893456000,
    _sd_alg: "sha-256",
    _sd: [propDigest, decoyDigest].sort(),
    scopes: [{ "...": elemDigest }],
    cnf: { jwk: holder.pubJwk },
  };
  const issJwt = signJwsWithNode(
    { alg: "ES256", typ: "example+sd-jwt" },
    issPayload,
    issuer.privateKey,
    "ES256",
  );

  const prefix = `${issJwt}~${rawPropDisc}~${rawElemDisc}~`;
  const sdHash = b64urlSha("sha-256", Buffer.from(prefix, "ascii"));
  const kbJwt = signJwsWithNode(
    { alg: "EdDSA", typ: "kb+jwt" },
    {
      aud: "https://moonbit-verifier.example",
      nonce: "openssl-cross-check",
      iat: 1735100010,
      sd_hash: sdHash,
    },
    holder.privateKey,
    "EdDSA",
  );
  const fullToken = `${prefix}${kbJwt}`;

  const verifyOut = runCli(runner, artifact, [
    "verify",
    fullToken,
    "--issuer-jwk",
    JSON.stringify(issuer.pubJwk),
    "--require-kb",
    "--aud",
    "https://moonbit-verifier.example",
    "--nonce",
    "openssl-cross-check",
    "--typ",
    "example+sd-jwt",
    "--now",
    "1735100020",
    "--kb-max-age",
    "8",
    "--leeway",
    "2",
    "--require-string",
    "department",
    "security",
    "--require-member",
    "scopes",
    "read:logs",
    "--json",
  ]);
  const verifyJson = JSON.parse(verifyOut.stdout);
  assert.equal(verifyJson.valid, true);
  assert.equal(verifyJson.issuer_alg, "ES256");
  assert.equal(verifyJson.sd_alg, "sha-256");
  assert.equal(verifyJson.key_binding_verified, true);
  assert.equal(verifyJson.disclosed_count, 2);
  assert.equal(verifyJson.processed_payload.department, "security");
  assert.deepEqual(verifyJson.processed_payload.scopes, ["read:logs"]);

  // A verifier expecting a challenge must reject an unbound presentation.
  const unbound = runCli(runner, artifact, [
    "verify", prefix, "--issuer-jwk", JSON.stringify(issuer.pubJwk),
    "--nonce", "openssl-cross-check", "--json",
  ], 1);
  // Some moonrun versions route wasm-gc eprintln to stdout. Require only
  // the rejection diagnostic on the two streams, with no credential output.
  assert.equal(unbound.stdout + unbound.stderr, "Verification failed: KeyBindingRequired");

  const auditOut = runCli(runner, artifact, ["audit", fullToken, "--strict", "--json"]);
  const auditJson = JSON.parse(auditOut.stdout);
  assert.equal(auditJson.kb_sd_hash_valid, true);
  assert.deepEqual(auditJson.findings, []);

  // Tamper 1: 1-bit flip in Issuer JWS signature
  const issParts = issJwt.split(".");
  const sigBytes = Buffer.from(issParts[2], "base64url");
  sigBytes[0] ^= 0x01;
  const tamperedIssJwt = `${issParts[0]}.${issParts[1]}.${sigBytes.toString("base64url")}`;
  const tamperedSigToken = `${tamperedIssJwt}~${rawPropDisc}~${rawElemDisc}~${kbJwt}`;
  runCli(
    runner,
    artifact,
    [
      "verify",
      tamperedSigToken,
      "--issuer-jwk",
      JSON.stringify(issuer.pubJwk),
      "--require-kb",
      "--aud",
      "https://moonbit-verifier.example",
      "--nonce",
      "openssl-cross-check",
    ],
    1,
  );

  // Tamper 2: valid KB-JWT signature, but 1-bit altered sd_hash
  const badSdBytes = Buffer.from(sdHash, "base64url");
  badSdBytes[0] ^= 0x01;
  const badKbJwt = signJwsWithNode(
    { alg: "EdDSA", typ: "kb+jwt" },
    {
      aud: "https://moonbit-verifier.example",
      nonce: "openssl-cross-check",
      iat: 1735100010,
      sd_hash: badSdBytes.toString("base64url"),
    },
    holder.privateKey,
    "EdDSA",
  );
  const tamperedSdHashToken = `${prefix}${badKbJwt}`;
  runCli(
    runner,
    artifact,
    [
      "verify",
      tamperedSdHashToken,
      "--issuer-jwk",
      JSON.stringify(issuer.pubJwk),
      "--require-kb",
      "--aud",
      "https://moonbit-verifier.example",
      "--nonce",
      "openssl-cross-check",
    ],
    1,
  );
  runCli(runner, artifact, ["audit", tamperedSdHashToken, "--strict"], 1);

  // Tamper 3: extra unreferenced disclosure (digest injection)
  const extraSalt = crypto.randomBytes(16).toString("base64url");
  const extraDisc = Buffer.from(`["${extraSalt}","role","superuser"]`, "utf8").toString("base64url");
  const extraPrefix = `${issJwt}~${rawPropDisc}~${rawElemDisc}~${extraDisc}~`;
  const extraKbJwt = signJwsWithNode(
    { alg: "EdDSA", typ: "kb+jwt" },
    {
      aud: "https://moonbit-verifier.example",
      nonce: "openssl-cross-check",
      iat: 1735100010,
      sd_hash: b64urlSha("sha-256", Buffer.from(extraPrefix, "ascii")),
    },
    holder.privateKey,
    "EdDSA",
  );
  const unrefToken = `${extraPrefix}${extraKbJwt}`;
  runCli(
    runner,
    artifact,
    [
      "verify",
      unrefToken,
      "--issuer-jwk",
      JSON.stringify(issuer.pubJwk),
      "--require-kb",
      "--aud",
      "https://moonbit-verifier.example",
      "--nonce",
      "openssl-cross-check",
    ],
    1,
  );
  runCli(runner, artifact, ["audit", unrefToken, "--strict"], 1);
}

function runSuiteForTarget(label, runner, artifact) {
  console.log(`[differential] Running Node.js <-> MoonBit (${label}) cross-verification...`);
  testMoonBitIssueAndPresentVerifiedByNode(runner, artifact);
  testNodeIssueVerifiedByMoonBitAndTamperRejection(runner, artifact);
  console.log(`[differential] PASSED (${label})`);
}

function main() {
  if (process.argv.length >= 4) {
    const [, , runner, artifact] = process.argv;
    runSuiteForTarget(`${runner}:${path.basename(artifact)}`, runner, artifact);
    return;
  }

  for (const target of ["js", "wasm-gc"]) {
    execFileSync("moon", ["build", "--release", "--target", target, "cmd/main"], {
      cwd: repoRoot,
      stdio: "inherit",
    });
  }
  runSuiteForTarget(
    "js (Node.js)",
    process.execPath,
    path.join(repoRoot, "_build", "js", "release", "build", "cmd", "main", "main.js"),
  );
  runSuiteForTarget(
    "wasm-gc (moonrun)",
    "moonrun",
    path.join(repoRoot, "_build", "wasm-gc", "release", "build", "cmd", "main", "main.wasm"),
  );
}

main();
