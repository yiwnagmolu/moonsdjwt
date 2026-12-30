import { execFileSync } from "node:child_process";

// The moon package manager and moonc compiler have independent versions.
const versions = execFileSync("moon", ["version", "--all"], { encoding: "utf8" });
process.stdout.write(versions);
const compiler = versions.match(/^moonc\s+v?([^\s+]+)/m)?.[1];
const match = compiler?.match(/^(\d+)\.(\d+)\.(\d+)(?:-(.+))?$/);
if (!match) throw new Error("Cannot identify the moonc version");
const [, major, minor, patch, prerelease] = match;
const rc = prerelease?.match(/^rc\.?(\d+)$/);
const newer = +major > 1 || (+major === 1 && (+minor > 0 || +patch > 0));
if (!newer && !(+major === 1 && (!prerelease || (rc && +rc[1] >= 3)))) {
  throw new Error("Expected moonc >= 1.0.0-rc3, found " + compiler);
}
