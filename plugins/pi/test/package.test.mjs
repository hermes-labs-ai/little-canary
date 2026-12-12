import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const manifest = JSON.parse(readFileSync(resolve(root, "package.json"), "utf8"));

test("Pi package version matches the core release", () => {
  assert.equal(manifest.name, "@hermes-labs/little-canary-pi");
  const core = readFileSync(resolve(root, "../../little_canary/__init__.py"), "utf8");
  const version = core.match(/^__version__ = "([^"]+)"/m)?.[1];
  assert.equal(manifest.version, version);
});

test("README pairs a conditional npm install with the pinned Git fallback", () => {
  const readme = readFileSync(resolve(root, "README.md"), "utf8");
  const releaseCommit = "5587b5565e90057785c3f30a03f58337cfeadee6";
  assert.ok(readme.includes(`pi install git:github.com/hermes-labs-ai/little-canary@${releaseCommit}\n`));
  assert.ok(readme.includes(`pi install npm:${manifest.name}\n`));
  assert.ok(readme.includes("If the package is unavailable on npm"));
  assert.ok(manifest.keywords.includes("pi-package"));
  assert.deepEqual(manifest.pi.extensions, ["./index.js"]);
});

test("repository-root manifest exposes only the Pi extension to Git installs", () => {
  const rootManifest = JSON.parse(readFileSync(resolve(root, "../../package.json"), "utf8"));
  assert.equal(rootManifest.private, true);
  assert.deepEqual(rootManifest.pi, { extensions: ["./plugins/pi/index.js"] });
  assert.deepEqual(rootManifest.engines, manifest.engines);
  assert.equal(rootManifest.dependencies, undefined);
});

test("npm archive contains only the standalone Pi package", () => {
  const output = execFileSync("npm", ["pack", "--dry-run", "--json"], { cwd: root, encoding: "utf8" });
  const files = JSON.parse(output)[0].files.map((file) => file.path).sort();
  assert.deepEqual(files, ["LICENSE", "README.md", "index.js", "package.json", "screen.js"]);
});
