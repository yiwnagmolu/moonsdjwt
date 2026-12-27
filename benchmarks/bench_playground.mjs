import { createRequire } from "node:module";
import { resolve } from "node:path";

const require = createRequire(import.meta.url);
const current = require("../_build/js/release/build/examples/playground/playground.js");
const builds = process.argv[2]
  ? { baseline: require(resolve(process.argv[2])), current }
  : { current };
const keys = ["age_over_18", "name", "birthdate", "city", "nationality"];

function batch(sdk) {
  const start = performance.now();
  for (let mask = 0; mask < 32; mask++) {
    const selection = keys.filter((_, i) => mask & (1 << i)).join(",");
    const result = JSON.parse(sdk.preview(selection));
    if (!result.payload) throw new Error(result.error || "Missing preview");
  }
  return (performance.now() - start) / 32;
}

for (const sdk of Object.values(builds)) batch(sdk);
const samples = Array.from({ length: 5 }, () =>
  Object.fromEntries(Object.entries(builds).map(([name, sdk]) => [name, batch(sdk)]))
);
for (const name of Object.keys(builds)) {
  const times = samples.map(sample => sample[name]);
  console.log(name, "ms/preview", times.map(t => t.toFixed(4)), "median", times.sort((a, b) => a - b)[2].toFixed(4));
}
