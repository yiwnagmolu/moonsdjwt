import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = new URL("../../", import.meta.url);
execFileSync("moon", ["build", "--release", "--target", "js", "examples/playground"], {
  cwd: root,
  stdio: "inherit",
});
const bundle = readFileSync(new URL("_build/js/release/build/examples/playground/playground.js", root), "utf8");
const template = readFileSync(new URL("index.html", import.meta.url), "utf8");
const output = new URL("_build/moonsdjwt-demo.html", root);
if (/<\/script/i.test(bundle)) throw new Error("Unexpected script end tag in MoonBit output");
writeFileSync(output, template.replace("/* MOONBIT_BUNDLE */", () => bundle));
console.log(fileURLToPath(output));
