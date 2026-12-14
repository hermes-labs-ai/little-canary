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

test("README pins the Git install to the dual-host fix and identifies affected npm users", () => {
  const readme = readFileSync(resolve(root, "README.md"), "utf8");
  const releaseCommit = "1407c0f3c578ed02c1fedf0b96c023aa5391f321";
  assert.ok(readme.includes(`pi install git:github.com/hermes-labs-ai/little-canary@${releaseCommit}\n`));
  assert.match(readme, /Oh My Pi 19[.]6[.]1, version 0[.]5[.]1 from npm/);
  assert.ok(readme.includes(`pi install npm:${manifest.name}@${manifest.version}\n`));
  assert.ok(readme.includes(`omp plugin install ${manifest.name}@${manifest.version}\n`));
  assert.doesNotMatch(readme, /^(?:pi install npm:|omp plugin install )@hermes-labs\/little-canary-pi$/m);
});

test("both catalogs can discover the same extension entry point", () => {
  for (const word of ["pi-package", "omp-extension", "prompt-injection"]) {
    assert.ok(manifest.keywords.includes(word));
  }
  assert.deepEqual(manifest.pi.extensions, ["./index.js"]);
  assert.deepEqual(manifest.omp?.extensions ?? manifest.pi.extensions, ["./index.js"]);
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
