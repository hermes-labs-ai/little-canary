import assert from "node:assert/strict";
import test from "node:test";

import { LittleCanaryPlugin } from "../index.js";
import plugin from "../v2/index.js";

async function install(t, verdict) {
  const seen = [];
  const warnings = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.match(url, /^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?\/check$/);
    assert.equal(options.redirect, "error");
    assert.equal(options.proxy, false);
    seen.push(JSON.parse(options.body).text);
    return Response.json(verdict);
  });
  t.mock.method(process.stderr, "write", (line) => {
    warnings.push(line);
    return true;
  });
  const session = {};
  const tools = {};
  await plugin.setup({
    session: { hook(name, handler) { session[name] = handler; } },
    tool: { hook(name, handler) { tools[name] = handler; } },
  });
  assert.deepEqual(Object.keys(session), ["prompt"]);
  assert.deepEqual(Object.keys(tools), ["execute.after"]);
  return { prompt: session.prompt, after: tools["execute.after"], seen, warnings };
}

test("V2 screens submitted text and warns without changing the prompt", async (t) => {
  const { prompt, seen, warnings } = await install(t, { safe: false });
  const event = { prompt: { text: "Review the draft agenda.", files: [{ uri: "file:///sample" }] } };
  const original = structuredClone(event);
  assert.equal(await prompt(event), undefined);
  assert.deepEqual(event, original);
  assert.deepEqual(seen, ["Review the draft agenda."]);
  assert.match(warnings[0], /screening service.*cannot block/);
});

test("V2 withholds declined direct tool text while preserving file parts and metadata", async (t) => {
  const { after, seen, warnings } = await install(t, { safe: false });
  const file = { type: "file", mime: "text/plain", uri: "file:///sample" };
  const metadata = { source: "fixture" };
  const original = { output: "Readable summary", content: [{ type: "text", text: "Agenda draft" }, file], metadata };
  const event = { status: "completed", codemode: false, result: original };
  await after(event);
  assert.deepEqual(seen, ["Readable summary\nAgenda draft"]);
  assert.match(event.result.output, /Little Canary withheld/);
  assert.equal(event.result.content[0].text, event.result.output);
  assert.equal(event.result.content[1], file);
  assert.equal(event.result.metadata, metadata);
  assert.equal(original.content[0].text, "Agenda draft");
  assert.match(warnings[0], /Tool result withheld/);
});

test("V2 withholds string content and checks direct results only", async (t) => {
  const { after, seen } = await install(t, { safe: false });
  const content = "Meeting notes";
  const event = { status: "completed", codemode: false, result: { content } };
  await after(event);
  assert.match(event.result.content, /Little Canary withheld/);
  for (const details of [
    { status: "error", codemode: false },
    { status: "completed", codemode: true },
    { status: "completed", codemode: false, tool: "execute" },
  ]) {
    const skipped = { ...details, result: { content } };
    await after(skipped);
    assert.equal(skipped.result.content, content);
  }
  const direct = { status: "completed", codemode: false, tool: "example_execute", info: { name: "execute" }, result: { content } };
  await after(direct);
  assert.match(direct.result.content, /Little Canary withheld/);
  assert.deepEqual(seen, [content, content]);
});

test("V2 forwards tool text with an explicit diagnostic when coverage is incomplete", async (t) => {
  const { after, seen, warnings } = await install(t, { safe: true, degraded: true });
  const result = { content: "Routine inventory" };
  const event = { status: "completed", codemode: false, result };
  await after(event);
  assert.equal(event.result, result);
  assert.deepEqual(seen, ["Routine inventory"]);
  assert.match(warnings[0], /coverage is incomplete/);
});

test("V2 keeps an advisory visible when the canary ran but analysis failed", async (t) => {
  const { prompt, after, warnings } = await install(t, {
    safe: true, degraded: false, canary_status: "exercised", analysis_status: "failed",
    advisory: { flagged: true },
  });
  await prompt({ prompt: { text: "Meeting notes" } });
  const result = { output: "Meeting summary" };
  const event = { status: "completed", codemode: false, result };
  await after(event);
  assert.equal(event.result, result);
  assert.match(warnings[0], /Prompt flagged; screening coverage is incomplete/);
  assert.match(warnings[1], /Tool result flagged with incomplete screening coverage/);
});

test("V2 screens duplicate representations once and withholds both copies", async (t) => {
  const { after, seen } = await install(t, { safe: false });
  const note = "Warehouse note";
  const details = "Verified stock totals";
  const event = {
    status: "completed",
    codemode: false,
    result: {
      output: note + "\n" + details,
      content: [{ type: "text", text: note }, { type: "text", text: details }],
    },
  };
  await after(event);
  assert.deepEqual(seen, [note + "\n" + details]);
  assert.match(event.result.output, /Little Canary withheld/);
  assert.deepEqual(event.result.content.map((part) => part.text), [event.result.output, event.result.output]);
});

test("V2 warns and continues when a prompt event has no text field", async (t) => {
  const { prompt, seen, warnings } = await install(t, { safe: false });
  const events = [{}, { prompt: null }, { prompt: { text: 12 } }, null];
  for (const event of events) await prompt(event);
  assert.deepEqual(seen, []);
  assert.equal(warnings.length, events.length);
  for (const line of warnings) assert.match(line, /Prompt screening unavailable/);
});

test("V2 warns and preserves completed events missing a result object", async (t) => {
  const { after, seen, warnings } = await install(t, { safe: false });
  for (const result of [undefined, null, "unexpected"]) {
    const event = { status: "completed", result };
    await after(event);
    assert.equal(event.result, result);
  }
  assert.deepEqual(seen, []);
  assert.equal(warnings.length, 3);
  for (const line of warnings) assert.match(line, /Tool-result screening unavailable/);
});

test("both adapters withhold an unchecked tool result and say it was not checked", async (t) => {
  const { after, warnings } = await install(t, { safe: false, blocked_by: "input_capacity", degraded: true });
  const event = { status: "completed", tool: "read", result: { output: "long text" } };
  await after(event);
  // The first adapter leaves the proxy choice to the host, so it gets its own answer.
  t.mock.method(globalThis, "fetch", async () => Response.json({ safe: false, blocked_by: "input_capacity" }));
  const first = await LittleCanaryPlugin({});
  const output = { output: "long text" };
  await first["tool.execute.after"]({}, output);
  for (const text of [event.result.output, output.output, ...warnings]) {
    assert.match(text, /not checked/);
    assert.doesNotMatch(text, /rejected|long text/);
  }
  assert.equal(warnings.length, 2);
});
