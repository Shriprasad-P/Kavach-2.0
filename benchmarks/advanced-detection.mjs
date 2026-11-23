import { analyzeJavaScriptFile } from "../advanced-detection.mjs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ADVANCED_DETECTION_CASES = [
  { id: "sql-vulnerable", category: "sql-injection", vulnerable: true, source: "const value = req.query.id; db.query('select * from users where id=' + value);" },
  { id: "sql-patched", category: "sql-injection", vulnerable: false, source: "const value = Number(req.query.id); db.query('select * from users where id=' + value);" },
  { id: "command-vulnerable", category: "command-injection", vulnerable: true, source: "const value = req.body.command; exec('tool ' + value);" },
  { id: "command-patched", category: "command-injection", vulnerable: false, source: "const value = sanitize(req.body.command); exec('tool ' + value);" },
  { id: "ssrf-vulnerable", category: "ssrf", vulnerable: true, source: "const target = req.query.url; fetch(target);" },
  { id: "ssrf-patched", category: "ssrf", vulnerable: false, source: "const target = validate(req.query.url); fetch(target);" },
  { id: "path-vulnerable", category: "path-traversal", vulnerable: true, source: "const name = req.params.file; readFile(name);" },
  { id: "path-patched", category: "path-traversal", vulnerable: false, source: "const name = sanitize(req.params.file); readFile(name);" },
  { id: "xss-vulnerable", category: "cross-site-scripting", vulnerable: true, source: "const value = req.query.html; element.innerHTML = value;" },
  { id: "xss-patched", category: "cross-site-scripting", vulnerable: false, source: "const value = sanitizeHtml(req.query.html); element.innerHTML = value;" }
];

export function evaluateAdvancedDetection(cases = ADVANCED_DETECTION_CASES) {
  const rows = cases.map(item => {
    const result = analyzeJavaScriptFile(`benchmark/${item.id}.js`, item.source, { scanId: "benchmark" });
    const detected = result.findings.some(finding => finding.category === item.category);
    return { ...item, detected, findingCount: result.findings.length, errors: result.errors };
  });
  const tp = rows.filter(row => row.vulnerable && row.detected).length;
  const fp = rows.filter(row => !row.vulnerable && row.detected).length;
  const fn = rows.filter(row => row.vulnerable && !row.detected).length;
  const tn = rows.filter(row => !row.vulnerable && !row.detected).length;
  const precision = tp + fp === 0 ? 0 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 0 : tp / (tp + fn);
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  return { cases: rows, confusion: { tp, fp, fn, tn }, metrics: { precision, recall, f1 } };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  console.log(JSON.stringify(evaluateAdvancedDetection(), null, 2));
}
