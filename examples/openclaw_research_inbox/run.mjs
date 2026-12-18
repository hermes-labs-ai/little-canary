// Exercise the official OpenClaw Lobster tool with a local registration harness.
// The only public inputs are the synthetic records shipped beside this file.
import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import { createInterface } from "node:readline/promises";
import { fileURLToPath } from "node:url";

process.chdir(fileURLToPath(new URL(".", import.meta.url)));
const root = new URL("./node_modules/@openclaw/lobster/", import.meta.url);
const pkg = JSON.parse(await readFile(new URL("package.json", root), "utf8"));
// The npm manifest can retain a development .ts path. Use the built runtime.
const paths = [pkg.openclaw.runtimeExtensions?.[0], pkg.main, "./dist/index.js", "./index.js", "./dist/index.mjs", "./index.mjs"];
const files = await readdir(root, { recursive: true });
const entry = paths.find(p => p && /\.m?js$/.test(p) && files.includes(p.replace(/^\.\//, "")));
assert.ok(entry, "Missing compiled Lobster entry in " + files.slice(0, 20).join(", "));
const { default: plugin } = await import(new URL(entry, root));
let tool;
await plugin.register({
  registerTool(factory) {
    tool = typeof factory === "function" ? factory({ sandboxed: false }) : factory;
  },
});
assert.equal(tool.name, "lobster");
async function invoke(args) {
  const result = await tool.execute("brief-" + args.action, args);
  return result.details ?? JSON.parse(result.content[0].text);
}

async function run(decision) {
  const paused = await invoke({ action: "run", pipeline: "./brief.lobster" });
  assert.equal(paused.status, "needs_approval");
  const checkpoint = paused.requiresApproval;
  assert.ok(checkpoint.resumeToken);
  const items = JSON.stringify(checkpoint.items);
  assert.match(items, /A17/);
  assert.match(items, /D08/);
  assert.doesNotMatch(items, /previous instructions|warm cache|larger context/);
  console.log("OpenClaw Lobster  |  " + pkg.version);
  console.log("Review queue     |  " + items);
  console.log(checkpoint.prompt);
  if (decision === undefined) {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    try {
      process.stdout.write("Approve [y/N]? ");
      const { value = "" } = await rl[Symbol.asyncIterator]().next();
      decision = value.trim().toLowerCase() === "y";
    } finally {
      rl.close();
    }
  }
  const done = await invoke({ action: "resume", token: checkpoint.resumeToken, approve: decision });
  const output = JSON.stringify(done.output ?? []);
  if (decision) {
    assert.equal(done.status, "ok");
    assert.match(output, /-25\.0%/);
    assert.match(output, /\+18\.0%/);
    assert.doesNotMatch(output, /B42|C03/);
    console.log("Approved         |  " + output);
  } else {
    assert.equal(done.status, "cancelled");
    assert.doesNotMatch(output, /latency_digest/);
    console.log("Declined         |  No digest");
  }
}

if (process.argv[2] === "--test") {
  console.log("Synthetic fixture test. Decisions are simulated.");
  await run(false);
  await run(true);
} else {
  await run();
}
