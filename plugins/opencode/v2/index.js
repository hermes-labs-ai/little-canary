import { checkText, screenMessage } from "../screen.js";

const withheld = "[Little Canary withheld this tool result after the tool ran because the screening service rejected its text.]";
const uncheckedNotice = "[Little Canary withheld this tool result after the tool ran because its text was too long and was not checked in full.]";
const toolWarnings = {
  unchecked: "Tool result withheld because it was not checked in full. This is not a finding.",
  block: "Tool result withheld before OpenCode sent it to the model.",
  flag: "Tool result flagged. OpenCode continued.",
  "flag-degraded": "Tool result flagged with incomplete screening coverage. OpenCode continued.",
  degraded: "Tool-result screening coverage is incomplete. OpenCode continued.",
  unavailable: "Tool-result screening unavailable. OpenCode continued.",
};
const directScreening = {
  // OpenCode uses Bun. Keep the loopback request off environment HTTP proxies.
  fetchImpl: (url, options) => globalThis.fetch(url, { ...options, proxy: false }),
};

function warn(message) {
  process.stderr.write(`Little Canary: ${message}\n`);
}

function partHasText(part) {
  return part?.type === "text" && typeof part.text === "string" && part.text.length > 0;
}

async function screenToolResult(event) {
  if (event?.status !== "completed" || event.codemode || event.tool === "execute") return;
  const result = event.result;
  if (!result || typeof result !== "object" || Array.isArray(result)) {
    warn(toolWarnings.unavailable);
    return;
  }
  const output = typeof result.output === "string" ? result.output : "";
  const content = result.content;
  const parts = Array.isArray(content)
    ? content.filter(partHasText).map((part) => part.text)
    : typeof content === "string" ? [content] : [];
  const contentText = parts.join("\n");
  const duplicateOutput = output === contentText || parts.includes(output);
  const text = [duplicateOutput ? "" : output, contentText].filter(Boolean).join("\n");
  if (!text) return;

  const verdict = await checkText(text, directScreening);
  if (verdict === "block" || verdict === "unchecked") {
    const notice = verdict === "unchecked" ? uncheckedNotice : withheld;
    const next = { ...result };
    if (output) next.output = notice;
    if (Array.isArray(content)) {
      next.content = content.map((part) => partHasText(part) ? { ...part, text: notice } : part);
    } else if (typeof content === "string" && content) {
      next.content = notice;
    }
    event.result = next;
  }
  if (toolWarnings[verdict]) warn(toolWarnings[verdict]);
}

export default {
  id: "little-canary",
  async setup(ctx) {
    await ctx.session.hook("prompt", async (event) => {
      const text = event?.prompt?.text;
      if (typeof text !== "string") {
        warn("Prompt screening unavailable. OpenCode continued.");
        return;
      }
      const warning = await screenMessage(text, directScreening);
      if (warning) warn(warning);
    });
    await ctx.tool.hook("execute.after", screenToolResult);
  },
};
