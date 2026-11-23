import crypto from "node:crypto";
import path from "node:path";
import { parse } from "@babel/parser";
import traverseModule from "@babel/traverse";
import { normalizeFinding } from "./normalized-finding.mjs";

const traverse = traverseModule.default || traverseModule;
const CODE_EXTENSIONS = new Set([".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"]);
const SOURCE_NAMES = new Set(["req", "request", "ctx", "context"]);
const SANITIZER_NAMES = new Set(["sanitize", "sanitizeHtml", "escapeHtml", "encodeHtml", "validate", "parseInt", "Number"]);

function location(node, filePath) {
  return { path: filePath, line: node.loc?.start.line || 1, column: (node.loc?.start.column || 0) + 1 };
}

function memberName(node) {
  if (!node || node.type !== "MemberExpression" || node.computed || node.object.type !== "Identifier" || node.property.type !== "Identifier") return "";
  return node.object.name + "." + node.property.name;
}

function isSource(node) {
  if (!node) return false;
  if (node.type === "Identifier") return SOURCE_NAMES.has(node.name);
  const name = memberName(node);
  return /^(req|request|ctx|context)\.(query|body|params|headers)$/.test(name) || node.type === "MemberExpression" && node.object.type === "Identifier" && node.object.name === "process" && node.property?.name === "argv";
}

function containsTaint(node, tainted) {
  if (!node) return false;
  if (isSource(node)) return true;
  if (node.type === "Identifier") return tainted.has(node.name);
  if (node.type === "CallExpression" && node.callee.type === "Identifier" && SANITIZER_NAMES.has(node.callee.name)) return false;
  if (node.type === "BinaryExpression" || node.type === "LogicalExpression") return containsTaint(node.left, tainted) || containsTaint(node.right, tainted);
  if (node.type === "TemplateLiteral") return node.expressions.some(item => containsTaint(item, tainted));
  if (node.type === "MemberExpression") return containsTaint(node.object, tainted) || containsTaint(node.property, tainted);
  if (node.type === "CallExpression") return node.arguments.some(item => containsTaint(item, tainted));
  return false;
}

function sinkFor(pathNode) {
  const node = pathNode.node;
  if (node.type === "CallExpression") {
    const callee = node.callee;
    const name = callee.type === "Identifier" ? callee.name : memberName(callee);
    if (["eval", "Function", "child_process.exec", "exec", "execSync", "spawn", "spawnSync"].includes(name)) return { rule_id: "ast-command-injection", category: "command-injection", severity: "high", argument: node.arguments[0] };
    if (["query", "execute", "raw"].includes(name.split(".").pop())) return { rule_id: "ast-sql-injection", category: "sql-injection", severity: "high", argument: node.arguments[0] };
    if (["fetch", "axios", "request", "got"].includes(name.split(".").pop())) return { rule_id: "ast-ssrf", category: "ssrf", severity: "high", argument: node.arguments[0] };
    if (["readFile", "writeFile", "open", "createReadStream", "sendFile"].includes(name.split(".").pop())) return { rule_id: "ast-path-traversal", category: "path-traversal", severity: "high", argument: node.arguments[0] };
    if (name === "insertAdjacentHTML") return { rule_id: "ast-xss", category: "cross-site-scripting", severity: "high", argument: node.arguments[1] };
  }
  if (node.type === "AssignmentExpression" && node.left.type === "MemberExpression" && node.left.property?.name === "innerHTML") return { rule_id: "ast-xss", category: "cross-site-scripting", severity: "high", argument: node.right };
  return null;
}

export function analyzeJavaScriptFile(filePath, source, options = {}) {
  const ext = path.extname(filePath).toLowerCase();
  if (!CODE_EXTENSIONS.has(ext)) return { findings: [], errors: [] };
  let ast;
  try {
    ast = parse(source, { sourceType: "unambiguous", errorRecovery: false, plugins: ["jsx", "typescript", "classProperties", "optionalChaining", "topLevelAwait"] });
  } catch (error) {
    return { findings: [], errors: [{ path: filePath, message: "AST parse failed: " + error.message }] };
  }
  const tainted = new Set();
  const findings = [];
  traverse(ast, {
    VariableDeclarator(nodePath) {
      if (nodePath.node.id.type === "Identifier" && containsTaint(nodePath.node.init, tainted)) tainted.add(nodePath.node.id.name);
    },
    AssignmentExpression(nodePath) {
      const node = nodePath.node;
      if (node.left.type === "Identifier" && containsTaint(node.right, tainted)) tainted.add(node.left.name);
      const sink = sinkFor(nodePath);
      if (sink && containsTaint(sink.argument, tainted)) findings.push(makeFinding(filePath, nodePath, sink, options));
    },
    CallExpression(nodePath) {
      const sink = sinkFor(nodePath);
      if (sink && containsTaint(sink.argument, tainted)) findings.push(makeFinding(filePath, nodePath, sink, options));
    }
  });
  return { findings: dedupe(findings), errors: [] };
}

function makeFinding(filePath, nodePath, sink, options) {
  const sourceLine = nodePath.scope.path?.node?.loc?.start.line || nodePath.node.loc?.start.line || 1;
  const sinkLocation = location(nodePath.node, filePath);
  const sourceLocation = { path: filePath, line: sourceLine, column: 1 };
  const fingerprint = crypto.createHash("sha256").update([sink.rule_id, filePath, sourceLocation.line, sinkLocation.line].join(":" )).digest("hex").slice(0, 24);
  return normalizeFinding({
    id: "ast-" + fingerprint,
    fingerprint,
    rule_id: sink.rule_id,
    category: sink.category,
    severity: sink.severity,
    source_location: sourceLocation,
    sink_location: sinkLocation,
    trace: [{ kind: "observed", path: filePath, line: sourceLocation.line, label: "tainted input" }, { kind: "observed", path: filePath, line: sinkLocation.line, label: "dangerous sink" }],
    evidence: [{ kind: "ast", path: filePath, line: sinkLocation.line, message: "AST taint flow reached a supported sink." }],
    status: "needs_validation",
    confidence: "ast-taint",
    blockers: ["Static analysis does not prove runtime exploitability."],
    engine: "ast-taint-v1",
    revision: options.revision || "unknown",
    scan_id: options.scanId || null
  });
}

function dedupe(findings) {
  return Array.from(new Map(findings.map(item => [item.fingerprint, item])).values());
}

export function analyzeJavaScriptFiles(files, options = {}) {
  const result = { findings: [], errors: [] };
  for (const file of files) {
    const analyzed = analyzeJavaScriptFile(file.path, file.content, options);
    result.findings.push(...analyzed.findings);
    result.errors.push(...analyzed.errors);
  }
  result.findings = dedupe(result.findings);
  return result;
}
