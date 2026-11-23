const MAX_RESPONSE_BYTES = 64 * 1024;

export function parseRepairResponse(raw) {
  const text = String(raw || "").trim().replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, "");
  if (Buffer.byteLength(text, "utf8") > MAX_RESPONSE_BYTES) throw new Error("The repair provider response exceeded the bounded output limit.");
  let value;
  try { value = JSON.parse(text); } catch { throw new Error("The repair provider returned malformed JSON."); }
  if (!value || typeof value !== "object" || Array.isArray(value) || typeof value.explanation !== "string" || !value.explanation.trim() || !Array.isArray(value.compatibility_risks)) {
    throw new Error("The repair provider response is missing required fields.");
  }
  const risks = value.compatibility_risks.map(item => String(item || "").trim()).filter(Boolean).slice(0, 8);
  if (risks.length !== value.compatibility_risks.length) throw new Error("The repair provider returned an invalid compatibility risk.");
  return { explanation: value.explanation.trim().slice(0, 1200), compatibility_risks: risks.map(item => item.slice(0, 320)) };
}

export async function runRepairProvider(call, { timeoutMs = 30_000, maxResponseBytes = MAX_RESPONSE_BYTES } = {}) {
  if (typeof call !== "function") return { state: "unavailable", error: "No repair provider is configured." };
  let timer;
  try {
    const raw = await Promise.race([
      Promise.resolve().then(call),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error("The repair provider timed out.")), Math.max(1, Number(timeoutMs) || 30_000)); })
    ]);
    if (Buffer.byteLength(String(raw || ""), "utf8") > maxResponseBytes) return { state: "failed", error: "The repair provider response exceeded the bounded output limit." };
    return { state: "completed", ...parseRepairResponse(raw) };
  } catch (error) {
    return { state: "failed", error: String(error?.message || "The repair provider failed.").slice(0, 600) };
  } finally {
    clearTimeout(timer);
  }
}
