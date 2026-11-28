// Decides whether a targeted re-run of the Cloudflare security audit skill still reports the finding an agent fixed.
// The decision leans toward "still present": a plausible match fails verification rather than risk a false VERIFIED.

const REVIEWED_STATUSES = new Set(["covered", "candidate"]);
const CLOUD_PROVIDERS = new Set(["codex", "gemini-cli"]);

function sinkOf(record) {
  const trace = Array.isArray(record?.trace) ? record.trace : [];
  return trace.find(step => step?.kind === "sink") || trace.at(-1) || (Array.isArray(record?.evidence) ? record.evidence[0] : null) || {};
}

function entryOf(record) {
  const trace = Array.isArray(record?.trace) ? record.trace : [];
  return trace.find(step => step?.kind === "entrypoint") || trace[0] || {};
}

function words(value) {
  return new Set(String(value || "").toLowerCase().split(/[^a-z0-9]+/).filter(word => word.length > 2));
}

function similarity(a, b) {
  const left = words(a);
  const right = words(b);
  if (!left.size || !right.size) return 0;
  let shared = 0;
  for (const word of left) if (right.has(word)) shared += 1;
  return shared / (left.size + right.size - shared);
}

// The paths the audit should re-check: the finding's trace and evidence files plus the files the fix changed (max 16, the scope limit).
export function reauditScope(finding, changedFiles = []) {
  const paths = [finding?.path, ...(finding?.files || []), ...changedFiles].filter(item => typeof item === "string" && item && !item.startsWith("/") && !item.split("/").includes(".."));
  return [...new Set(paths)].slice(0, 16);
}

// The provider and model that produced the original audit, so the re-audit asks the same reviewer.
export function reauditModel(result) {
  const review = result?.modelReview || {};
  const provider = String(review.provider || "").trim();
  const model = String(review.model || "").trim();
  if (!provider || !model) return null;
  return { provider, model, cloud: CLOUD_PROVIDERS.has(provider) };
}

export function findOriginalInAudit(original, audit) {
  const records = Array.isArray(audit?.findings) ? audit.findings.filter(item => item && item.verdict !== "rejected") : [];
  const originalSink = original?.trace?.length ? sinkOf(original).file : original?.path;
  const originalEntry = entryOf(original).file;
  const originalText = [original?.title, original?.root_cause || original?.description].join(" ");
  return records.find(record => {
    if (original?.fingerprint && record.fingerprint === original.fingerprint) return true;
    if (!originalSink || sinkOf(record).file !== originalSink) return false;
    if (originalEntry && entryOf(record).file === originalEntry) return true;
    return similarity(originalText, [record.title, record.root_cause || record.claimed_root_cause || record.description].join(" ")) >= 0.5;
  }) || null;
}

function reviewedPaths(audit) {
  const reviewed = new Set();
  for (const unit of Array.isArray(audit?.coverage_ledger) ? audit.coverage_ledger : []) {
    if (!REVIEWED_STATUSES.has(unit?.status)) continue;
    for (const rel of [...(unit.starting_paths || []), ...(unit.reviewed_paths || [])]) reviewed.add(rel);
  }
  return reviewed;
}

export function evaluateReaudit(original, audit) {
  if (!audit) return { state: "incomplete", message: "The Cloudflare audit did not produce a result for the fixed files." };
  const match = findOriginalInAudit(original, audit);
  if (match) {
    const sink = sinkOf(match);
    return { state: "unresolved", message: `The re-audit still reports this issue: “${match.title || match.fingerprint}” at ${sink.file || "unknown"}:${sink.line || "?"}.`, match: { fingerprint: match.fingerprint, title: match.title, verdict: match.verdict, sink } };
  }
  const sinkFile = original?.trace?.length ? sinkOf(original).file : original?.path;
  if (sinkFile && !reviewedPaths(audit).has(sinkFile)) {
    const reasons = (audit.incomplete_reasons || []).slice(0, 2).join(" ");
    return { state: "incomplete", message: `The re-audit did not cover ${sinkFile}, so it cannot confirm the fix.${reasons ? " " + reasons : ""}` };
  }
  const gaps = audit.run_status && audit.run_status !== "complete"
    ? ` The re-audit run itself was ${audit.run_status}${(audit.incomplete_reasons || []).length ? ` (${audit.incomplete_reasons.slice(0, 2).join(" ")})` : ""}, but its coverage included ${sinkFile || "the fixed files"}.`
    : "";
  return { state: "verified", message: `The Cloudflare audit re-checked ${sinkFile || "the fixed files"} with the same model and no longer reports this issue.${gaps}` };
}
