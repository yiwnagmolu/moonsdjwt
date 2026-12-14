import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..");

function parseArgs(argv) {
  const opts = {
    baseline: null,
    samples: 5,
    out: null,
    smoke: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--smoke") {
      opts.smoke = true;
    } else if (arg === "--baseline" && i + 1 < argv.length) {
      opts.baseline = argv[++i];
    } else if (arg === "--samples" && i + 1 < argv.length) {
      opts.samples = Number.parseInt(argv[++i], 10);
    } else if (arg === "--out" && i + 1 < argv.length) {
      opts.out = argv[++i];
    } else {
      throw new Error(`Unknown or incomplete argument: ${arg}`);
    }
  }
  return opts;
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1
    ? sorted[mid]
    : (sorted[mid - 1] + sorted[mid]) / 2;
}

function round1(n) {
  return Math.round(n * 10) / 10;
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

function buildTarget(dir, target) {
  execFileSync("moon", ["build", "--release", "--target", target, "cmd/main"], {
    cwd: dir,
    stdio: "pipe",
  });
  const ext = target === "js" ? "js" : "wasm";
  return {
    runner: target === "js" ? process.execPath : "moonrun",
    artifact: path.join(dir, "_build", target, "release", "build", "cmd", "main", `main.${ext}`),
  };
}

function runTimed(spec, args, cwd) {
  const t0 = performance.now();
  const stdout = execFileSync(spec.runner, [spec.artifact, ...args], {
    cwd,
    encoding: "utf8",
  }).trim();
  const ms = performance.now() - t0;
  return { ms, stdout };
}

function runUntimed(spec, args, cwd) {
  return execFileSync(spec.runner, [spec.artifact, ...args], {
    cwd,
    encoding: "utf8",
  }).trim();
}

function createWorkloads(setupSpec) {
  const issEcPriv = JSON.stringify({
    kty: "EC",
    crv: "P-256",
    d: "ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE",
    kid: "iss-ec",
  });
  const issEcPub = JSON.stringify({
    kty: "EC",
    crv: "P-256",
    x: "YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y",
    y: "eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk",
    kid: "iss-ec",
  });
  const holdEcPriv = JSON.stringify({
    kty: "EC",
    crv: "P-256",
    d: "c2A1Rp7UPedqIG_yUZ358JSUlNuUnbiUpOZuVPvvPg4",
    kid: "hold-ec",
  });
  const holdEcPub = JSON.stringify({
    kty: "EC",
    crv: "P-256",
    x: "JAJM79xAr8nM7x7F26vLS7dC6oQvdgJadE49MGFK5LA",
    y: "rUaTBYuW65zjnaOQAOYsxH58ghlBdEbNeMnORhOPlJ8",
    kid: "hold-ec",
  });

  const issEdPriv = JSON.stringify({
    kty: "OKP",
    crv: "Ed25519",
    d: "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
    kid: "iss-ed",
  });
  const issEdPub = JSON.stringify({
    kty: "OKP",
    crv: "Ed25519",
    x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    kid: "iss-ed",
  });
  const holdEdPriv = JSON.stringify({
    kty: "OKP",
    crv: "Ed25519",
    d: "ySg34L710eh4XvBdE980DVvFgs7cm8ATPgSfC9V4XN8",
    kid: "hold-ed",
  });
  const holdEdPub = JSON.stringify({
    kty: "OKP",
    crv: "Ed25519",
    x: "sISHc12JWwDIc7xm9HWRss-pNm0xYngT_DvxjsvY5l0",
    kid: "hold-ed",
  });

  // 24 claims (flat + nested + array)
  const claims24 = {
    iss: "https://bench-issuer.example",
    sub: "subject-bench-24",
    iat: 1735100000,
    exp: 1893456000,
    given_name: "Alice",
    family_name: "Zhang",
    birthdate: "1994-05-12",
    locale: "zh-CN",
    address: {
      street: "88 Century Ave",
      city: "Shanghai",
      region: "SH",
      country: "CN",
    },
    roles: ["reader", "editor", "auditor", "operator"],
  };
  const disclose24 = [
    "given_name",
    "family_name",
    "birthdate",
    "locale",
    "address",
    "address.street",
    "address.city",
    "address.region",
    "address.country",
    "roles[0]",
    "roles[1]",
    "roles[2]",
    "roles[3]",
  ];
  for (let i = 0; i < 11; i++) {
    const k = `attr_${String(i).padStart(2, "0")}`;
    claims24[k] = `value-${i}-${"x".repeat(24)}`;
    disclose24.push(k);
  }
  const claims24Json = JSON.stringify(claims24);
  const disclose24Csv = disclose24.join(",");
  const selectSubCsv = "given_name,address.city,roles[2],attr_00,attr_05,attr_10";

  const issuedEc24 = runUntimed(
    setupSpec,
    [
      "issue",
      "--claims",
      claims24Json,
      "--disclose",
      disclose24Csv,
      "--decoys",
      "8",
      "--issuer-jwk",
      issEcPriv,
      "--holder-jwk",
      holdEcPub,
      "--typ",
      "dc+sd-jwt",
      "--seed",
      "bench-ec-24",
    ],
    repoRoot,
  );

  const presEcKb = runUntimed(
    setupSpec,
    [
      "present",
      issuedEc24,
      "--select",
      selectSubCsv,
      "--holder-jwk",
      holdEcPriv,
      "--aud",
      "https://bench-rp.example",
      "--nonce",
      "bench-nonce-ec",
      "--iat",
      "1735100050",
    ],
    repoRoot,
  );

  const issuedEd24 = runUntimed(
    setupSpec,
    [
      "issue",
      "--claims",
      claims24Json,
      "--disclose",
      disclose24Csv,
      "--decoys",
      "8",
      "--issuer-jwk",
      issEdPriv,
      "--holder-jwk",
      holdEdPub,
      "--typ",
      "agent+sd-jwt",
      "--seed",
      "bench-ed-24",
    ],
    repoRoot,
  );

  const presEdKb = runUntimed(
    setupSpec,
    [
      "present",
      issuedEd24,
      "--select",
      selectSubCsv,
      "--holder-jwk",
      holdEdPriv,
      "--aud",
      "https://bench-rp.example",
      "--nonce",
      "bench-nonce-ed",
      "--iat",
      "1735100050",
    ],
    repoRoot,
  );

  // 64-claim SHA-512 credential for heavy digest + JSON + Base64url auditing
  const claims64 = {
    iss: "https://bench-audit.example",
    sub: "subject-bench-64",
    iat: 1735100000,
    exp: 1893456000,
  };
  const disclose64 = [];
  for (let i = 0; i < 64; i++) {
    const k = `claim_${String(i).padStart(2, "0")}`;
    claims64[k] = `payload-item-${i}-${"abcdef0123456789".repeat(2)}`;
    disclose64.push(k);
  }
  const issued64Sha512 = runUntimed(
    setupSpec,
    [
      "issue",
      "--claims",
      JSON.stringify(claims64),
      "--disclose",
      disclose64.join(","),
      "--decoys",
      "8",
      "--issuer-jwk",
      issEcPriv,
      "--holder-jwk",
      holdEcPub,
      "--hash",
      "sha-512",
      "--typ",
      "dc+sd-jwt",
      "--seed",
      "bench-audit-64",
    ],
    repoRoot,
  );
  const pres64Sha512 = runUntimed(
    setupSpec,
    [
      "present",
      issued64Sha512,
      "--select",
      disclose64.slice(0, 48).join(","),
      "--holder-jwk",
      holdEcPriv,
      "--aud",
      "https://bench-audit-rp.example",
      "--nonce",
      "bench-nonce-64",
      "--iat",
      "1735100050",
    ],
    repoRoot,
  );

  return [
    {
      name: "es256-issue-24disc",
      args: [
        "issue",
        "--claims",
        claims24Json,
        "--disclose",
        disclose24Csv,
        "--decoys",
        "8",
        "--issuer-jwk",
        issEcPriv,
        "--holder-jwk",
        holdEcPub,
        "--typ",
        "dc+sd-jwt",
        "--seed",
        "bench-ec-24",
      ],
      verifyOutput: (out) => {
        assert.ok(out.includes("~"));
        return out;
      },
    },
    {
      name: "es256-present-kb",
      args: [
        "present",
        issuedEc24,
        "--select",
        selectSubCsv,
        "--holder-jwk",
        holdEcPriv,
        "--aud",
        "https://bench-rp.example",
        "--nonce",
        "bench-nonce-ec",
        "--iat",
        "1735100050",
      ],
      verifyOutput: (out) => {
        // issuer_jwt + 7 disclosures (6 selected paths + recursive ancestor `address`) + kb_jwt
        assert.equal(out.split("~").length, 9);
        return out;
      },
    },
    {
      name: "es256-verify-dual",
      args: [
        "verify",
        presEcKb,
        "--issuer-jwk",
        issEcPub,
        "--require-kb",
        "--aud",
        "https://bench-rp.example",
        "--nonce",
        "bench-nonce-ec",
        "--json",
      ],
      verifyOutput: (out) => {
        const j = JSON.parse(out);
        assert.equal(j.valid, true);
        assert.equal(j.key_binding_verified, true);
        return JSON.stringify(j.processed_payload);
      },
    },
    {
      name: "eddsa-verify-dual",
      args: [
        "verify",
        presEdKb,
        "--issuer-jwk",
        issEdPub,
        "--require-kb",
        "--aud",
        "https://bench-rp.example",
        "--nonce",
        "bench-nonce-ed",
        "--json",
      ],
      verifyOutput: (out) => {
        const j = JSON.parse(out);
        assert.equal(j.valid, true);
        assert.equal(j.key_binding_verified, true);
        return JSON.stringify(j.processed_payload);
      },
    },
    {
      name: "sha512-audit-64claims",
      args: ["audit", pres64Sha512, "--strict", "--json"],
      verifyOutput: (out) => {
        const j = JSON.parse(out);
        assert.equal(j.kb_sd_hash_valid, true);
        assert.equal(j.disclosed_count, 48);
        assert.equal(j.error_count, 0);
        return out;
      },
    },
  ];
}

function runSmoke() {
  const target = process.env.MOON_TARGET || "js";
  const spec = buildTarget(repoRoot, target);
  const workloads = createWorkloads(spec);
  console.log(`[bench:smoke] Running ${workloads.length} workloads on ${target}...`);
  for (const w of workloads) {
    const res = runTimed(spec, w.args, repoRoot);
    w.verifyOutput(res.stdout);
    console.log(`  - ${w.name}: ${round1(res.ms)} ms`);
  }
  console.log("[bench:smoke] PASSED");
}

function runComparison(opts) {
  const baselineSha = execFileSync("git", ["rev-parse", opts.baseline], {
    cwd: repoRoot,
    encoding: "utf8",
  }).trim();
  const candidateSha = execFileSync("git", ["rev-parse", "HEAD"], {
    cwd: repoRoot,
    encoding: "utf8",
  }).trim();
  const moonVersion = execFileSync("moon", ["version", "--all"], {
    cwd: repoRoot,
    encoding: "utf8",
  }).trim();

  const tempWorktree = fs.mkdtempSync(path.join(os.tmpdir(), "moonsdjwt-bench-"));
  try {
    execFileSync("git", ["worktree", "add", "--detach", tempWorktree, baselineSha], {
      cwd: repoRoot,
      stdio: "pipe",
    });

    const targets = ["js", "wasm-gc"];
    const baseSpecs = {};
    const candSpecs = {};
    for (const target of targets) {
      baseSpecs[target] = buildTarget(tempWorktree, target);
      candSpecs[target] = buildTarget(repoRoot, target);
    }

    const workloads = createWorkloads(candSpecs.js);
    const results = [];

    for (const w of workloads) {
      for (const target of targets) {
        const bSpec = baseSpecs[target];
        const cSpec = candSpecs[target];

        // Warmup once for each side
        const wb = runTimed(bSpec, w.args, repoRoot);
        const wc = runTimed(cSpec, w.args, repoRoot);
        assert.equal(w.verifyOutput(wb.stdout), w.verifyOutput(wc.stdout));

        const baseMs = [];
        const candMs = [];
        for (let s = 0; s < opts.samples; s++) {
          if (s % 2 === 0) {
            const rB = runTimed(bSpec, w.args, repoRoot);
            const rC = runTimed(cSpec, w.args, repoRoot);
            assert.equal(w.verifyOutput(rB.stdout), w.verifyOutput(rC.stdout));
            baseMs.push(round2(rB.ms));
            candMs.push(round2(rC.ms));
          } else {
            const rC = runTimed(cSpec, w.args, repoRoot);
            const rB = runTimed(bSpec, w.args, repoRoot);
            assert.equal(w.verifyOutput(rB.stdout), w.verifyOutput(rC.stdout));
            baseMs.push(round2(rB.ms));
            candMs.push(round2(rC.ms));
          }
        }

        const baseMed = round2(median(baseMs));
        const candMed = round2(median(candMs));
        const speedup = round2(baseMed / candMed);
        const deltaPct = round1(((candMed - baseMed) / baseMed) * 100);
        results.push({
          case: w.name,
          target,
          baseline_ms: baseMs,
          candidate_ms: candMs,
          baseline_median_ms: baseMed,
          candidate_median_ms: candMed,
          speedup,
          delta_pct: deltaPct,
        });
        console.log(
          `${w.name} [${target}]: ${baseMed} ms -> ${candMed} ms (${speedup}x, ${deltaPct}%)`,
        );
      }
    }

    const cpus = os.cpus();
    const report = {
      environment: {
        os: `${os.platform()} ${os.release()} ${os.arch()}`,
        cpu_model: cpus[0]?.model || "unknown",
        cpu_cores: cpus.length,
        node_version: process.version,
        moon_version: moonVersion,
        baseline_ref: opts.baseline,
        baseline_sha: baselineSha,
        candidate_sha: candidateSha,
        samples: opts.samples,
        measured_at: new Date().toISOString(),
      },
      results,
    };

    if (opts.out) {
      const outPath = path.resolve(repoRoot, opts.out);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
      console.log(`Saved benchmark report to ${outPath}`);
    }
  } finally {
    try {
      execFileSync("git", ["worktree", "remove", "--force", tempWorktree], {
        cwd: repoRoot,
        stdio: "pipe",
      });
    } catch {
      fs.rmSync(tempWorktree, { recursive: true, force: true });
    }
  }
}

const opts = parseArgs(process.argv.slice(2));
if (opts.smoke) {
  runSmoke();
} else if (opts.baseline) {
  runComparison(opts);
} else {
  throw new Error("Specify either --smoke or --baseline <git-ref>");
}
