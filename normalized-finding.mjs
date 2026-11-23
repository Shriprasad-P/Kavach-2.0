import crypto from "node:crypto";

export const FINDING_SCHEMA_VERSION = "kavach-finding/v1";

export function findingFingerprint(parts) {
  return crypto.createHash("sha256").update(JSON.stringify(parts)).digest("hex").slice(0, 24);
}

export function isSafeFindingPath(value) {
  if (typeof value !== "string" || !value || value.includes("\\") || value.startsWith("/") || /^[A-Za-z]:/.test(value)) return false;
  const parts = value.split("/");
  return parts.every(part => part && part !== "." && part !== "..");
}

export function normalizeFinding(input) {
  const source = input.source_location;
  const sink = input.sink_location;
  if (!isSafeFindingPath(source?.path) || !Number.isInteger(source.line) || source.line < 1) throw new Error("Finding source location is invalid.");
  if (!isSafeFindingPath(sink?.path) || !Number.isInteger(sink.line) || sink.line < 1) throw new Error("Finding sink location is invalid.");
  const fingerprint = input.fingerprint || findingFingerprint([input.rule_id, input.category, source.path, source.line, sink.path, sink.line]);
  return {
    schema: FINDING_SCHEMA_VERSION,
    id: input.id || "finding-" + fingerprint,
    fingerprint,
    rule_id: String(input.rule_id || "unknown"),
    category: String(input.category || "unknown"),
    severity: ["critical", "high", "medium", "low", "info"].includes(input.severity) ? input.severity : "medium",
    source_location: { path: String(source.path), line: source.line, column: Number.isInteger(source.column) ? source.column : 1 },
    sink_location: { path: String(sink.path), line: sink.line, column: Number.isInteger(sink.column) ? sink.column : 1 },
    trace: Array.isArray(input.trace) ? input.trace : [],
    evidence: Array.isArray(input.evidence) ? input.evidence : [],
    status: input.status || "needs_validation",
    confidence: input.confidence || "inferred",
    blockers: Array.isArray(input.blockers) ? input.blockers : [],
    engine: input.engine || "unknown",
    revision: input.revision || "unknown",
    scan_id: input.scan_id || null
  };
}

export function validateFindingCollection(findings) {
  const valid = [];
  const errors = [];
  const seen = new Set();
  for (const finding of Array.isArray(findings) ? findings : []) {
    try {
      if (finding?.schema !== FINDING_SCHEMA_VERSION) throw new Error("Unsupported finding schema.");
      if (seen.has(finding.fingerprint)) throw new Error("Duplicate finding fingerprint.");
      const normalized = normalizeFinding(finding);
      seen.add(normalized.fingerprint);
      valid.push(normalized);
    } catch (error) {
      errors.push({ id: finding?.id || null, message: error.message || "Finding validation failed." });
    }
  }
  return { findings: valid, errors };
}
