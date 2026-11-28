import crypto from "node:crypto";

// Strict unified-diff handling for patches proposed by the ADK Fix Generation Agent.
// Only modifications of files that already exist in the scanned snapshot are allowed:
// no file creation, deletion, renames, binary patches, or edits to secrets/manifests' scripts.

export const AGENT_PATCH_HANDLER = "adk-agent-patch";
const MAX_DIFF_BYTES = 24_000;
const MAX_FILES = 8;
const MAX_CHANGED_LINES = 400;

function safePath(value) {
  const rel = String(value || "").trim().replaceAll("\\", "/").replace(/^[ab]\//, "");
  if (!rel || rel.startsWith("/") || rel.split("/").some(part => !part || part === "." || part === "..")) return null;
  if (/(?:^|\/)\.env(?:\.|$)/i.test(rel) || /(?:^|\/)(?:secret|credential)/i.test(rel) || /(?:^|\/)\.git(?:\/|$)/.test(rel)) return null;
  return rel;
}

function sha256(content) {
  return crypto.createHash("sha256").update(content).digest("hex");
}

export function parseUnifiedDiff(diffText) {
  const text = String(diffText || "").replace(/\r\n/g, "\n");
  if (!text.trim()) throw new Error("The agent patch is empty.");
  if (Buffer.byteLength(text, "utf8") > MAX_DIFF_BYTES) throw new Error("The agent patch exceeds the bounded diff size.");
  if (/^GIT binary patch|^Binary files /m.test(text)) throw new Error("Binary patches are not supported.");
  if (/^(?:rename|copy) (?:from|to) |^(?:new|deleted) file mode /m.test(text)) throw new Error("The agent patch may only modify existing files; renames, creations and deletions are not allowed.");
  const lines = text.split("\n");
  const files = [];
  let current = null;
  let hunk = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith("--- ")) {
      const next = lines[i + 1] || "";
      if (!next.startsWith("+++ ")) throw new Error("The agent patch has a malformed file header.");
      const from = line.slice(4).split("\t")[0].trim();
      const to = next.slice(4).split("\t")[0].trim();
      if (from === "/dev/null" || to === "/dev/null") throw new Error("The agent patch may only modify existing files.");
      const fromPath = safePath(from);
      const toPath = safePath(to);
      if (!fromPath || !toPath || fromPath !== toPath) throw new Error("The agent patch targets an unsafe or renamed path.");
      current = { path: toPath, hunks: [] };
      files.push(current);
      hunk = null;
      i++;
      continue;
    }
    const header = line.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
    if (header) {
      if (!current) throw new Error("The agent patch has a hunk without a file header.");
      hunk = { oldStart: Number(header[1]), oldCount: header[2] === undefined ? 1 : Number(header[2]), newCount: header[4] === undefined ? 1 : Number(header[4]), lines: [] };
      current.hunks.push(hunk);
      continue;
    }
    if (!hunk) continue;
    if (line.startsWith("\\ No newline")) continue;
    const tag = line[0];
    if (tag === " " || tag === "-" || tag === "+") hunk.lines.push({ tag, text: line.slice(1) });
    else if (line === "") hunk.lines.push({ tag: " ", text: "", bare: true });
    else { hunk = null; }
  }
  if (!files.length || files.some(file => !file.hunks.length)) throw new Error("The agent patch contains no applicable hunks.");
  if (files.length > MAX_FILES) throw new Error(`The agent patch may touch at most ${MAX_FILES} files.`);
  if (new Set(files.map(file => file.path)).size !== files.length) throw new Error("The agent patch lists the same file more than once.");
  let changed = 0;
  for (const file of files) {
    for (const h of file.hunks) {
      // Bare empty lines at the end of a hunk are usually the diff's trailing newline, not real context.
      while (h.lines.length && h.lines.at(-1).bare) h.lines.pop();
      // Models often miscount hunk headers. Counts are not trusted; every context and removed line must still
      // match the file exactly when the hunk is applied, which is the real safety check.
      const edits = h.lines.filter(l => l.tag !== " ").length;
      if (!edits) throw new Error(`The agent patch has a hunk without changes in ${file.path}.`);
      changed += edits;
    }
  }
  if (changed > MAX_CHANGED_LINES) throw new Error("The agent patch changes too many lines for an approved targeted repair.");
  return files;
}

function findBlock(haystack, needle, preferredIndex) {
  const matches = [];
  for (let i = 0; i + needle.length <= haystack.length; i++) {
    let ok = true;
    for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) { ok = false; break; }
    if (ok) matches.push(i);
  }
  if (!matches.length) return -1;
  if (matches.includes(preferredIndex)) return preferredIndex;
  if (matches.length === 1) return matches[0];
  return -2;
}

export function applyFilePatch(content, filePatch) {
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const trailingNewline = content.endsWith("\n");
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  if (trailingNewline) lines.pop();
  let offset = 0;
  for (const h of filePatch.hunks) {
    const oldBlock = h.lines.filter(l => l.tag !== "+").map(l => l.text);
    const newBlock = h.lines.filter(l => l.tag !== "-").map(l => l.text);
    const preferred = Math.max(0, h.oldStart - 1 + offset);
    const at = oldBlock.length ? findBlock(lines, oldBlock, preferred) : Math.min(preferred, lines.length);
    if (at === -1) throw new Error(`The agent patch does not match the scanned content of ${filePatch.path}.`);
    if (at === -2) throw new Error(`The agent patch context is ambiguous in ${filePatch.path}.`);
    lines.splice(at, oldBlock.length, ...newBlock);
    offset += newBlock.length - oldBlock.length;
  }
  return lines.join(eol) + (trailingNewline ? eol : "");
}

export function applyUnifiedDiff(files, diffText) {
  const patches = parseUnifiedDiff(diffText);
  const byPath = new Map((files || []).map(file => [String(file?.path || ""), file]));
  return patches.map(patch => {
    const original = byPath.get(patch.path);
    if (!original || typeof original.content !== "string") throw new Error(`The agent patch targets ${patch.path}, which is not in the scanned snapshot.`);
    const updated = applyFilePatch(original.content, patch);
    if (updated === original.content) throw new Error(`The agent patch makes no change to ${patch.path}.`);
    return { path: patch.path, from: original.content, to: updated };
  });
}

// Build a repair proposal from an ADK fix so it can flow through the normal approve → isolate → verify pipeline.
export function buildAgentPatchProposal({ fix, files, workflow = {} }) {
  if (!fix || typeof fix.unified_diff !== "string") throw new Error("No agent-generated patch was provided.");
  const changes = applyUnifiedDiff(files, fix.unified_diff);
  const touched = changes.map(change => change.path);
  const declared = Array.isArray(fix.affected_files) ? fix.affected_files.map(safePath).filter(Boolean) : [];
  if (declared.length && touched.some(item => !declared.includes(item))) throw new Error("The agent patch modifies files it did not declare.");
  if (touched.some(item => /(?:^|\/)package(?:-lock)?\.json$|(?:^|\/)npm-shrinkwrap\.json$|(?:^|\/)\.github\//.test(item))) {
    throw new Error("Agent patches may not modify package manifests, lockfiles or CI workflows; use the dependency repair handler instead.");
  }
  const byPath = new Map(files.map(file => [file.path, file.content]));
  return {
    handler: AGENT_PATCH_HANDLER,
    risk_class: "HIGH RISK",
    max_attempts: 3,
    unified_diff: fix.unified_diff,
    affected_files: touched,
    expected_original_hashes: Object.fromEntries(touched.map(rel => [rel, sha256(byPath.get(rel))])),
    explanation: String(fix.explanation || "").slice(0, 1600),
    tests: Array.isArray(fix.tests) ? fix.tests.map(String).slice(0, 12) : [],
    risks: Array.isArray(fix.risks) ? fix.risks.map(String).slice(0, 12) : [],
    agent: { provider: String(workflow.provider || ""), model: String(workflow.model || ""), revision: String(workflow.revision || "") },
    approval_required: true
  };
}

// Pick the files the agent needs for this finding (sink, trace, evidence, attack-path nodes) before filling with others,
// so the vulnerable file is never dropped by the 24-file evidence limit.
export function agentEvidenceFiles(finding, files) {
  const pool = Array.isArray(files) ? files.filter(item => typeof item?.path === "string" && typeof item?.content === "string" && Buffer.byteLength(item.content, "utf8") <= 512 * 1024) : [];
  const wanted = new Set([finding.path, ...(finding.files || []), ...(finding.trace || []).map(step => step?.file), ...(finding.evidence || []).map(item => item?.file), ...(finding.attackPaths || []).flatMap(item => [item?.source?.path, item?.sink?.path])].filter(Boolean));
  const relevant = pool.filter(item => wanted.has(item.path));
  if (wanted.size && !relevant.length) return [];
  const chosen = [...relevant];
  const manifest = pool.find(item => item.path === "package.json");
  if (manifest && !chosen.includes(manifest)) chosen.push(manifest);
  let total = chosen.reduce((sum, item) => sum + Buffer.byteLength(item.content, "utf8"), 0);
  for (const item of pool) {
    if (chosen.length >= 24) break;
    if (chosen.includes(item)) continue;
    const bytes = Buffer.byteLength(item.content, "utf8");
    if (total + bytes > 3 * 1024 * 1024) continue;
    chosen.push(item);
    total += bytes;
  }
  return chosen.slice(0, 24);
}

// Deterministic source IDs include the line index, so a patch that only shifts lines would change the ID.
// Compare by file, rule and the flagged code instead.
export function sameSourceFinding(item, original) {
  if (!item || !original) return false;
  if (original.fingerprint && item.fingerprint === original.fingerprint) return true;
  if (item.id === original.id) return true;
  return item.path === original.path && item.rule === original.rule && Boolean(original.rule) && String(item.evidence || "").trim() === String(original.evidence || "").trim();
}


// Small local models write exact find/replace edits far more reliably than unified diffs.
// Each edit's `find` must appear exactly once in the scanned file; Kavach then builds the unified diff itself,
// so every later safety check (exact context, hashes, approval, isolation) is unchanged.
const CONTEXT_LINES = 3;

function lineIndexAt(text, offset) {
  let line = 0;
  for (let i = 0; i < offset; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

// Line-level diff of two small blocks (LCS), so unchanged lines inside a hunk stay as context.
function lineDiff(oldLines, newLines) {
  if (oldLines.length * newLines.length > 160_000) return oldLines.map(line => "-" + line).concat(newLines.map(line => "+" + line));
  const rows = oldLines.length + 1;
  const cols = newLines.length + 1;
  const table = Array.from({ length: rows }, () => new Uint32Array(cols));
  for (let i = oldLines.length - 1; i >= 0; i--) for (let j = newLines.length - 1; j >= 0; j--) table[i][j] = oldLines[i] === newLines[j] ? table[i + 1][j + 1] + 1 : Math.max(table[i + 1][j], table[i][j + 1]);
  const out = [];
  let i = 0;
  let j = 0;
  while (i < oldLines.length && j < newLines.length) {
    if (oldLines[i] === newLines[j]) { out.push(" " + oldLines[i]); i++; j++; }
    else if (table[i + 1][j] >= table[i][j + 1]) out.push("-" + oldLines[i++]);
    else out.push("+" + newLines[j++]);
  }
  while (i < oldLines.length) out.push("-" + oldLines[i++]);
  while (j < newLines.length) out.push("+" + newLines[j++]);
  return out;
}

export function diffFromEdits(files, edits) {
  if (!Array.isArray(edits) || !edits.length) throw new Error("The agent returned no edits.");
  if (edits.length > 24) throw new Error("The agent returned too many edits for a targeted repair.");
  const byPath = new Map((files || []).map(file => [String(file?.path || ""), String(file?.content ?? "")]));
  const grouped = new Map();
  for (const [index, edit] of edits.entries()) {
    const rel = safePath(edit?.file);
    const find = typeof edit?.find === "string" ? edit.find : "";
    const replace = typeof edit?.replace === "string" ? edit.replace : null;
    if (!rel) throw new Error(`Edit ${index + 1} targets an unsafe or missing file path.`);
    if (!byPath.has(rel)) throw new Error(`Edit ${index + 1} targets ${rel}, which is not in the scanned snapshot.`);
    if (!find.trim() || replace === null) throw new Error(`Edit ${index + 1} for ${rel} needs non-empty "find" text and a "replace" string.`);
    if (find === replace) throw new Error(`Edit ${index + 1} for ${rel} does not change anything.`);
    const content = byPath.get(rel).replace(/\r\n/g, "\n");
    const needle = find.replace(/\r\n/g, "\n");
    const first = content.indexOf(needle);
    if (first === -1) throw new Error(`Edit ${index + 1}: the "find" text was not found in ${rel}. Copy it exactly from the file, including indentation.`);
    if (content.indexOf(needle, first + 1) !== -1) throw new Error(`Edit ${index + 1}: the "find" text appears more than once in ${rel}. Include more surrounding lines so it is unique.`);
    if (!grouped.has(rel)) grouped.set(rel, []);
    grouped.get(rel).push({ start: first, end: first + needle.length, replace: replace.replace(/\r\n/g, "\n") });
  }
  let diff = "";
  for (const [rel, list] of grouped) {
    const content = byPath.get(rel).replace(/\r\n/g, "\n");
    const lines = content.split("\n");
    const trailing = content.endsWith("\n");
    if (trailing) lines.pop();
    list.sort((a, b) => a.start - b.start);
    for (let i = 1; i < list.length; i++) if (list[i].start < list[i - 1].end) throw new Error(`Two edits overlap in ${rel}; combine them into one edit.`);
    // Expand each edit to whole lines, then group edits whose context windows touch into one hunk.
    const blocks = list.map(edit => {
      const startLine = lineIndexAt(content, edit.start);
      const endLine = lineIndexAt(content, Math.max(edit.start, edit.end - 1));
      return { startLine, endLine, edit };
    });
    const hunks = [];
    for (const block of blocks) {
      const last = hunks.at(-1);
      if (last && block.startLine - last.endLine <= CONTEXT_LINES * 2 + 1) { last.endLine = Math.max(last.endLine, block.endLine); last.edits.push(block.edit); }
      else hunks.push({ startLine: block.startLine, endLine: block.endLine, edits: [block.edit] });
    }
    let fileDiff = `--- a/${rel}\n+++ b/${rel}\n`;
    let shift = 0;
    for (const hunk of hunks) {
      const from = Math.max(0, hunk.startLine - CONTEXT_LINES);
      const to = Math.min(lines.length - 1, hunk.endLine + CONTEXT_LINES);
      const regionStart = lines.slice(0, hunk.startLine).join("\n").length + (hunk.startLine ? 1 : 0);
      const regionEnd = lines.slice(0, hunk.endLine + 1).join("\n").length;
      let region = content.slice(regionStart, regionEnd);
      for (const edit of [...hunk.edits].reverse()) region = region.slice(0, edit.start - regionStart) + edit.replace + region.slice(edit.end - regionStart);
      let oldBody = lines.slice(hunk.startLine, hunk.endLine + 1);
      let newBody = region.split("\n");
      let before = lines.slice(from, hunk.startLine);
      let after = lines.slice(hunk.endLine + 1, to + 1);
      // Show unchanged lines at the edges of the block as context, not as removed-and-re-added.
      while (oldBody.length > 1 && newBody.length > 1 && oldBody[0] === newBody[0]) { before.push(oldBody.shift()); newBody.shift(); }
      while (oldBody.length > 1 && newBody.length > 1 && oldBody.at(-1) === newBody.at(-1)) { after.unshift(oldBody.pop()); newBody.pop(); }
      const oldCount = before.length + oldBody.length + after.length;
      const newCount = before.length + newBody.length + after.length;
      fileDiff += `@@ -${from + 1},${oldCount} +${from + 1 + shift},${newCount} @@\n`;
      fileDiff += before.map(line => " " + line).join("\n") + (before.length ? "\n" : "");
      fileDiff += lineDiff(oldBody, newBody).join("\n") + "\n";
      fileDiff += after.map(line => " " + line).join("\n") + (after.length ? "\n" : "");
      shift += newCount - oldCount;
    }
    diff += fileDiff;
  }
  return { unified_diff: diff, affected_files: [...grouped.keys()] };
}

// Pull the informative lines (errors, assertion results) out of a long test or rescan log.
export function keyErrorLines(detail, maxLines = 12) {
  const lines = String(detail || "").split(/\r?\n/).map(line => line.replace(/^#\s?/, "").trim()).filter(Boolean);
  const important = lines.filter(line => /error|not ok|assert|cannot|can't|not defined|not a function|expected|actual|failed|still reports|unresolved|no such file/i.test(line) && !/^(?:duration_ms|type|location|stack|code):/i.test(line));
  const picked = [...new Set(important.length ? important : lines.slice(0, maxLines))].slice(0, maxLines);
  return picked.map(line => "  " + line.slice(0, 240)).join("\n");
}

// Summarise why the previous agent fix for this finding failed (tests, re-audit), so the next attempt can correct it.
export function priorFailureFeedback(job, attempts = []) {
  if (!job || job.proposal?.handler !== AGENT_PATCH_HANDLER || !["FAILED", "PARTIALLY_VERIFIED", "NEEDS_DEVELOPER_REVIEW"].includes(job.status)) return "";
  const latest = Array.isArray(attempts) && attempts.length ? attempts[0] : null;
  const failing = (latest?.checks || []).filter(check => check?.mandatory && check.status !== "passed");
  if (!failing.length && !job.error_message) return "";
  const details = failing.map(check => `${check.name} ${check.status}:\n${keyErrorLines(check.detail)}`);
  if (!details.length) details.push(String(job.error_message).slice(0, 700));
  return [
    "Your previous fix for this finding was applied in isolation but did not pass verification.",
    "Previous diff:", String(job.proposal.unified_diff || "").slice(0, 2500),
    "What failed:", ...details,
    "Write a different fix that removes the vulnerability without breaking existing behaviour or tests. Prefer a safe API (for example an argument array instead of a shell string) over stripping characters."
  ].join("\n").slice(0, 4000);
}
