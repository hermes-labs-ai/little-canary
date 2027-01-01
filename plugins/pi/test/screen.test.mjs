import assert from "node:assert/strict";
import { test } from "node:test";
import { createInputHandler, DEFAULT_ENDPOINT } from "../screen.js";

const input = { type: "input", source: "interactive", text: "inspect this" };

function context() {
  const notices = [];
  return { ctx: { hasUI: true, ui: { notify: (...args) => notices.push(args) } }, notices };
}

function response(verdict) {
  return { ok: true, json: async () => verdict };
}

test("safe input reaches Pi unchanged", async () => {
  let request;
  const { ctx, notices } = context();
  const handler = createInputHandler({ fetchImpl: async (url, options) => {
    request = { url, options };
    return response({ safe: true, degraded: false, canary_status: "exercised", analysis_status: "exercised" });
  } });
  assert.deepEqual(await handler(input, ctx), { action: "continue" });
  assert.equal(request.url, DEFAULT_ENDPOINT);
  assert.equal(request.options.redirect, "error");
  assert.deepEqual(JSON.parse(request.options.body), { text: input.text });
  assert.deepEqual(notices, []);
});

test("unsafe verdict handles input before model processing", async () => {
  const { ctx, notices } = context();
  const handler = createInputHandler({ fetchImpl: async () => response({ safe: false }) });
  const result = await handler(input, ctx);
  assert.equal(result.action, "handled", "Pi checks the action");
  assert.equal(result.handled, true, "Oh My Pi checks the boolean");
  assert.match(notices[0][0], /requested a stop/);
});

test("an input that was not checked is stopped and is not called dangerous", async () => {
  const { ctx, notices } = context();
  const handler = createInputHandler({
    fetchImpl: async () => response({ safe: false, blocked_by: "input_capacity" }),
  });
  // The service counts characters, so 4,000 emoji are not a long input.
  for (const [text, isLong] of [["x".repeat(4000), false], ["\u{1F600}".repeat(4000), false], ["x".repeat(4001), true]]) {
    assert.deepEqual(await handler({ ...input, text }, ctx), { action: "handled", handled: true });
    const [message] = notices.pop();
    assert.match(message, /not checked/);
    assert.match(message, /not a finding/);
    assert.equal(/long input/.test(message), isLong);
    assert.equal(/shorter parts/.test(message), isLong);
  }
});

test("a broken notification cannot undo either stop signal", async () => {
  const handler = createInputHandler({ fetchImpl: async () => response({ safe: false }) });
  const ctx = { hasUI: true, ui: { notify() { throw new Error("UI unavailable"); } } };
  assert.deepEqual(await handler(input, ctx), { action: "handled", handled: true });
});

test("flagged advisory continues with a warning", async () => {
  const { ctx, notices } = context();
  const handler = createInputHandler({ fetchImpl: async () => response({
    safe: true, degraded: false, canary_status: "exercised", analysis_status: "exercised", advisory: { flagged: true },
  }) });
  assert.deepEqual(await handler(input, ctx), { action: "continue" });
  assert.match(notices[0][0], /flagged this input/);
});

test("missing or failed analysis warns without stopping Pi", async () => {
  for (const analysis of [{}, { analysis_status: "failed" }, { analysis_status: "not_applicable" }]) {
    const { ctx, notices } = context();
    const handler = createInputHandler({ fetchImpl: async () => response({
      safe: true, degraded: false, canary_status: "exercised", ...analysis,
    }) });
    assert.deepEqual(await handler(input, ctx), { action: "continue" });
    assert.match(notices[0][0], /incomplete.*Check the local screening service/);
  }
});

test("degraded and unavailable screening continue with warnings", async () => {
  const { ctx, notices } = context();
  const degraded = createInputHandler({ fetchImpl: async () => response({
    safe: true, degraded: true, canary_status: "failed",
  }) });
  assert.deepEqual(await degraded(input, ctx), { action: "continue" });
  assert.match(notices[0][0], /incomplete/);
  const unavailable = createInputHandler({ fetchImpl: async () => { throw new Error("offline"); } });
  assert.deepEqual(await unavailable(input, ctx), { action: "continue" });
  assert.match(notices[1][0], /unavailable/);
});

test("invalid endpoint cannot send the input to a remote host", async () => {
  let called = false;
  const { ctx, notices } = context();
  const handler = createInputHandler({
    endpoint: "https://example.com/check",
    fetchImpl: async () => { called = true; return response({ safe: true }); },
  });
  assert.deepEqual(await handler(input, ctx), { action: "continue" });
  assert.equal(called, false);
  assert.match(notices[0][0], /unavailable/);
});

test("empty input does not call the screening service", async () => {
  const handler = createInputHandler({ fetchImpl: async () => { throw new Error("unexpected"); } });
  assert.deepEqual(await handler({ ...input, text: "" }, context().ctx), { action: "continue" });
});

test("incomplete coverage does not hide a finding", async () => {
  const { ctx, notices } = context();
  const handler = createInputHandler({ fetchImpl: async () => response({
    safe: true, degraded: false, canary_status: "exercised", advisory: { flagged: true },
  }) });
  assert.deepEqual(await handler(input, ctx), { action: "continue" });
  assert.ok(notices.some(([message]) => message.includes("incomplete")));
  assert.ok(notices.some(([message]) => message.includes("flagged this input")));
});

test("long text gets a longer wait, which the service is told", async (t) => {
  const waits = [];
  t.mock.method(AbortSignal, "timeout", (ms) => { waits.push(ms); return new AbortController().signal; });
  const declared = [];
  const fetchImpl = async (_url, options) => {
    declared.push(options.headers["x-little-canary-wait-ms"]);
    return response({ safe: true, degraded: false, canary_status: "exercised", analysis_status: "exercised" });
  };
  const handler = createInputHandler({ fetchImpl });
  for (const text of ["hello", "x".repeat(4000), "x".repeat(4001)]) await handler({ ...input, text }, context().ctx);
  assert.deepEqual(waits, [3000, 3000, 10500]);
  assert.deepEqual(declared, ["3000", "3000", "10500"]);
});
