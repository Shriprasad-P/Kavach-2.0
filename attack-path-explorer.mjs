import { findingFingerprint, isSafeFindingPath } from "./normalized-finding.mjs";

const MAX_PATHS = 200;

export function buildAttackPaths(findings, options = {}) {
  const paths = [];
  const errors = [];
  for (const finding of Array.isArray(findings) ? findings.slice(0, MAX_PATHS) : []) {
    if (!finding || !isSafeFindingPath(finding.source_location?.path) || !isSafeFindingPath(finding.sink_location?.path)) {
      errors.push({ id: finding?.id || null, message: "Attack path skipped because a finding location is unsafe." });
      continue;
    }
    const id = "path-" + findingFingerprint([finding.fingerprint, finding.source_location, finding.sink_location]);
    paths.push({
      id,
      finding_id: finding.id,
      fingerprint: finding.fingerprint,
      category: finding.category,
      severity: finding.severity,
      status: "needs_validation",
      reachability: "observed-static-flow",
      source: finding.source_location,
      sink: finding.sink_location,
      steps: Array.isArray(finding.trace) ? finding.trace : [],
      evidence: Array.isArray(finding.evidence) ? finding.evidence : [],
      blockers: ["Static source flow does not prove runtime reachability or exploitability."],
      scan_id: options.scanId || finding.scan_id || null
    });
  }
  return { paths, errors, truncated: Array.isArray(findings) && findings.length > MAX_PATHS };
}
