import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Script } from "node:vm";
import sdk from "../_build/js/release/build/examples/playground/playground.js";

const html = readFileSync(new URL("../_build/moonsdjwt-demo.html", import.meta.url), "utf8");
assert.ok(!html.includes("/* MOONBIT_BUNDLE */"));
new Script(html.match(/<script>([\s\S]+)<\/script>/)[1]);

const keys = ["age_over_18", "name", "birthdate", "city", "nationality"];
function expectRejected(selection) {
  const response = JSON.parse(sdk.present(selection));
  assert.ok(response.error);
  assert.ok(!("token" in response));
}
expectRejected("name");
sdk.preview("name");
sdk.preview("city");
expectRejected("name");
expectRejected("city");
sdk.preview("birthdate");
assert.ok(JSON.parse(sdk.preview("unknown")).error);
expectRejected("birthdate");
let issuerJwt;
for (let mask = 0; mask < 2 ** keys.length; mask++) {
  const selected = keys.filter((_, i) => mask & (1 << i));
  const preview = JSON.parse(sdk.preview(selected.join(",")));
  assert.ok(!("token" in preview));
  const { token, wallet } = JSON.parse(sdk.present(selected.join(",")));
  expectRejected(selected.join(","));
  issuerJwt ??= token.split("~")[0];
  assert.equal(token.split("~")[0], issuerJwt);
  const result = JSON.parse(sdk.verify(token, false));
  assert.deepEqual(preview.payload, result.payload);
  assert.deepEqual(preview.wallet, wallet);
  assert.equal(result.bound, true);
  assert.equal(result.count, selected.length);
  const { iss, cnf, ...personal } = result.payload;
  assert.equal(iss, "https://issuer.example");
  assert.ok(cnf.jwk);
  assert.deepEqual(personal, Object.fromEntries(selected.map(key => [key, wallet[key]])));

  const replay = JSON.parse(sdk.verify(token, true));
  assert.match(replay.error, /'aud' mismatch/);
  assert.ok(!("payload" in replay));
}
assert.ok(JSON.parse(sdk.preview("unknown")).error);
assert.ok(JSON.parse(sdk.present("unknown")).error);
assert.ok(JSON.parse(sdk.verify("invalid", false)).error);
console.log("Playground passed all 32 selections and cross-audience checks.");
