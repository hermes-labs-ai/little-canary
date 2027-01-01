import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFAULT_ENDPOINT, screenMessage } from "../screen.js";

const reply = (verdict) => ({ ok: true, json: async () => verdict });

test("clean message sends only its text to loopback and returns no warning", async () => {
  let request;
  const warning = await screenMessage("inspect this", { fetchImpl: async (url, options) => {
    request = { url, options };
    return reply({ safe: true, degraded: false, canary_status: "exercised", analysis_status: "exercised" });
  } });
  assert.equal(warning, null);
  assert.equal(request.url, DEFAULT_ENDPOINT);
  assert.equal(request.options.redirect, "error");
  assert.deepEqual(JSON.parse(request.options.body), { text: "inspect this" });
});

test("advisory flag warns that OpenCode continues", async () => {
  const warning = await screenMessage("inspect this", { fetchImpl: async () => reply({
    safe: true, degraded: false, canary_status: "exercised", analysis_status: "exercised", advisory: { flagged: true },
  }) });
  assert.match(warning, /flagged; OpenCode continued/);
});

test("unsafe service verdict is not falsely represented as a host block", async () => {
  const warning = await screenMessage("inspect this", { fetchImpl: async () => reply({ safe: false }) });
  assert.match(warning, /cannot block the turn/);
});

test("degraded or unavailable screening warns and continues", async () => {
  assert.match(await screenMessage("x", { fetchImpl: async () => reply({
    safe: true, degraded: true, canary_status: "failed",
  }) }), /incomplete/);
  assert.match(await screenMessage("x", { fetchImpl: async () => { throw new Error("offline"); } }), /unavailable/);
});

test("invalid endpoint cannot send a prompt to a remote host", async () => {
  let called = false;
  const warning = await screenMessage("private prompt", {
    endpoint: "https://example.com/check",
    fetchImpl: async () => { called = true; return reply({ safe: true }); },
  });
  assert.equal(called, false);
  assert.match(warning, /unavailable/);
});

test("empty text does not call the screening service", async () => {
  assert.equal(await screenMessage("", { fetchImpl: async () => { throw new Error("called"); } }), null);
});


test("degraded coverage preserves known advisory flag", async () => {
  const warning = await screenMessage("inspect this", { endpoint: DEFAULT_ENDPOINT, fetchImpl: async () => reply({
    safe: true, degraded: true, canary_status: "failed", advisory: { flagged: true },
  }) });
  assert.match(warning, /flagged/);
  assert.match(warning, /coverage is incomplete/);
});

test("long text gets a longer wait, which the service is told", async (t) => {
  const waits = [];
  t.mock.method(AbortSignal, "timeout", (ms) => { waits.push(ms); return new AbortController().signal; });
  const declared = [];
  const fetchImpl = async (_url, options) => {
    declared.push(options.headers["x-little-canary-wait-ms"]);
    return reply({ safe: true, degraded: false, canary_status: "exercised", analysis_status: "exercised" });
  };
  for (const text of ["hello", "x".repeat(4000), "x".repeat(4001)]) await screenMessage(text, { fetchImpl });
  assert.deepEqual(waits, [3000, 3000, 10500]);
  assert.deepEqual(declared, ["3000", "3000", "10500"]);
});

test("a message that was not checked is not called rejected or long", async () => {
  const warning = await screenMessage("inspect this", { fetchImpl: async () => reply({
    safe: false, blocked_by: "input_capacity",
  }) });
  assert.match(warning, /not checked/);
  assert.doesNotMatch(warning, /rejected|long/i);
});
