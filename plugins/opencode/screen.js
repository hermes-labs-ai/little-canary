export const DEFAULT_ENDPOINT = "http://127.0.0.1:18421/check";
const TIMEOUT_MS = 3000;
// The service may read text over 4,000 characters. It then answers within the declared
// wait, which must stay a little longer than the 10 s the service may then take.
const LONG_TEXT = 4000;
const LONG_TIMEOUT_MS = 10_500;

function loopbackUrl(value) {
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

export async function checkText(text, {
  endpoint = process.env.LITTLE_CANARY_ENDPOINT || DEFAULT_ENDPOINT,
  fetchImpl = globalThis.fetch,
} = {}) {
  if (typeof text !== "string" || text.length === 0) return "skip";
  const url = loopbackUrl(endpoint);
  if (!url || typeof fetchImpl !== "function") return "unavailable";

  const waitMs = text.length > LONG_TEXT ? LONG_TIMEOUT_MS : TIMEOUT_MS;
  try {
    const response = await fetchImpl(url, {
      method: "POST",
      redirect: "error",
      headers: { "content-type": "application/json", "x-little-canary-wait-ms": String(waitMs) },
      body: JSON.stringify({ text }),
      signal: AbortSignal.timeout(waitMs),
    });
    if (!response.ok) throw new Error("service error");
    const verdict = await response.json();
    if (typeof verdict?.safe !== "boolean") throw new Error("invalid verdict");
    if (verdict.safe === false) return verdict.blocked_by === "input_capacity" ? "unchecked" : "block";
    if (
      verdict.degraded !== false ||
      verdict.canary_status !== "exercised" ||
      verdict.analysis_status !== "exercised"
    ) {
      return verdict.advisory?.flagged === true ? "flag-degraded" : "degraded";
    }
    if (verdict.advisory?.flagged === true) return "flag";
    return "pass";
  } catch {
    return "unavailable";
  }
}

export async function screenMessage(text, options) {
  const result = await checkText(text, options);
  if (result === "block") return "Prompt rejected by the screening service; this OpenCode hook cannot block the turn.";
  if (result === "unchecked") return "Long prompt was not checked in full; this is not a finding; OpenCode continued.";
  if (result === "flag-degraded") return "Prompt flagged; screening coverage is incomplete; OpenCode continued.";
  if (result === "degraded") return "Screening coverage is incomplete; OpenCode continued.";
  if (result === "flag") return "Prompt flagged; OpenCode continued.";
  if (result === "unavailable") return "Screening unavailable; OpenCode continued.";
  return null;
}
