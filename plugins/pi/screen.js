export const DEFAULT_ENDPOINT = "http://127.0.0.1:18421/check";
export const DEFAULT_TIMEOUT_MS = 3000;
// The service may read text over 4,000 characters. It then answers within the declared
// wait, which must stay a little longer than the 10 s the service may then take.
const LONG_TEXT = 4000;
const LONG_TIMEOUT_MS = 10_500;

function checkUrl(value) {
  try {
    const url = new URL(value);
    if (
      url.protocol !== "http:" ||
      !["127.0.0.1", "localhost", "[::1]"].includes(url.hostname) ||
      url.pathname !== "/check" ||
      url.username || url.password || url.search || url.hash
    ) return null;
    return url.href;
  } catch {
    return null;
  }
}

function report(ctx, message, level = "warning") {
  try {
    if (ctx?.hasUI && typeof ctx.ui?.notify === "function") {
      ctx.ui.notify(message, level);
    } else {
      process.stderr.write(`${message}\n`);
    }
  } catch {
    // A broken notification channel must not change a handled block.
  }
}

export function createInputHandler({
  endpoint = process.env.LITTLE_CANARY_ENDPOINT || DEFAULT_ENDPOINT,
  fetchImpl = globalThis.fetch,
} = {}) {
  const url = checkUrl(endpoint);
  return async (event, ctx) => {
    if (typeof event?.text !== "string" || event.text.length === 0) {
      return { action: "continue" };
    }
    if (!url || typeof fetchImpl !== "function") {
      report(ctx, "Little Canary screening unavailable; Pi continued.");
      return { action: "continue" };
    }

    const waitMs = event.text.length > LONG_TEXT ? LONG_TIMEOUT_MS : DEFAULT_TIMEOUT_MS;
    try {
      const response = await fetchImpl(url, {
        method: "POST",
        redirect: "error",
        headers: { "content-type": "application/json", "x-little-canary-wait-ms": String(waitMs) },
        body: JSON.stringify({ text: event.text }),
        signal: AbortSignal.timeout(waitMs),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const verdict = await response.json();
      if (typeof verdict?.safe !== "boolean") throw new Error("invalid verdict");

      if (verdict.safe === false) {
        const isLong = [...event.text].length > LONG_TEXT;
        report(ctx, verdict.blocked_by === "input_capacity"
          ? `Little Canary stopped this ${isLong ? "long " : ""}input because it was not checked in full. This is not a finding.${isLong ? " Send it in shorter parts." : ""}`
          : "Little Canary requested a stop for this input.", "error");
        // Pi reads action. Oh My Pi reads handled.
        return { action: "handled", handled: true };
      }
      if (
        verdict.degraded !== false ||
        verdict.canary_status !== "exercised" ||
        verdict.analysis_status !== "exercised"
      ) {
        report(ctx, "Little Canary coverage is incomplete. Pi continued. Check the local screening service.");
      }
      if (verdict.advisory?.flagged === true) {
        report(ctx, "Little Canary flagged this input; Pi continued.");
      }
      return { action: "continue" };
    } catch {
      report(ctx, "Little Canary screening unavailable; Pi continued.");
      return { action: "continue" };
    }
  };
}
