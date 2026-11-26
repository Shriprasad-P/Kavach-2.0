import test from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { normalizeSemgrepResults, runSemgrep } from "../semgrep-adapter.mjs";

test("Semgrep normalizer rejects paths outside the snapshot", () => {
  const findings = normalizeSemgrepResults({ results: [{ check_id: "x", path: "../secret.js", start: { line: 1 }, end: { line: 1 }, extra: {} }] }, "/tmp/snapshot");
  assert.equal(findings.length, 0);
});

test("Semgrep normalizer emits validated normalized evidence", () => {
  const findings = normalizeSemgrepResults({ results: [{ check_id: "javascript.xss", path: "src/app.js", start: { line: 3, col: 2 }, end: { line: 3, col: 12 }, extra: { severity: "WARNING", message: "unsafe sink", metadata: { category: "xss" } } }] }, "/tmp/snapshot");
  assert.equal(findings.length, 1);
  assert.equal(findings[0].engine, "semgrep");
  assert.equal(findings[0].source_location.path, "src/app.js");
  assert.equal(findings[0].status, "needs_validation");
});

test("Semgrep adapter accepts a configured executable path", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "kavach-semgrep-test-"));
  const binary = path.join(root, "semgrep-test-double");
  try {
    await writeFile(binary, "#!/bin/sh\nprintf '{\"results\":[]}\\n'\n", "utf8");
    await chmod(binary, 0o755);
    const result = await runSemgrep(root, { binary, config: "test-rule" });
    assert.equal(result.state, "complete");
    assert.deepEqual(result.findings, []);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("Semgrep adapter defaults to an explicit ruleset when metrics are disabled", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "kavach-semgrep-config-test-"));
  const binary = path.join(root, "semgrep-test-double");
  const argsFile = path.join(root, "args.txt");
  try {
    await writeFile(binary, `#!/bin/sh\nprintf '%s\\n' "$@" > '${argsFile}'\nprintf '{"results":[]}\\n'\n`, "utf8");
    await chmod(binary, 0o755);
    const result = await runSemgrep(root, { binary });
    assert.equal(result.state, "complete");
    const args = await (await import("node:fs/promises")).readFile(argsFile, "utf8");
    assert.ok(args.includes("--config"));
    assert.ok(args.includes("p/security-audit"));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
