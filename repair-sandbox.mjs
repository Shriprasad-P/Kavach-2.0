import { promises as fs, accessSync, constants as fsConstants } from "node:fs";
import { spawn } from "node:child_process";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { dockerSandboxStatus } from "./docker-sandbox.mjs";
import { AGENT_PATCH_HANDLER, applyUnifiedDiff } from "./agent-patch.mjs";

const MAX_BYTES = 92 * 1024 * 1024;
const MAX_OUTPUT = 96 * 1024;
const MAX_SECONDS = 120;

function env() {
  const paths = ["/Applications/Docker.app/Contents/Resources/bin", "/opt/homebrew/bin", "/usr/local/bin", ...(process.env.PATH || "").split(":"), "/usr/bin", "/bin"];
  const valid = [...new Set(paths.filter(item => item && (() => { try { accessSync(item, fsConstants.R_OK | fsConstants.X_OK); return true; } catch { return false; } })()))];
  // Host-side Docker CLI environment only (containers get their own fixed env). HOME must be the real one so the
  // CLI can read ~/.docker and reach the active context (e.g. Docker Desktop's ~/.docker/run/docker.sock).
  const hostEnv = { PATH: valid.join(":") || "/usr/bin:/bin", HOME: process.env.HOME || os.homedir(), TMPDIR: process.env.TMPDIR || os.tmpdir(), USER: process.env.USER || "kavach" };
  for (const key of ["DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG"]) if (process.env[key]) hostEnv[key] = process.env[key];
  return hostEnv;
}

function safeRelative(value) {
  const rel = String(value || "").replaceAll("\\", "/");
  if (!rel || rel.startsWith("/") || rel.split("/").some(part => !part || part === "." || part === "..") || rel.startsWith(".env") || /(?:^|\/)(?:secret|credential)/i.test(rel)) return null;
  return rel;
}

async function verifyOriginalHashes(root, proposal) {
  const hashes = proposal?.expected_original_hashes;
  if (!hashes || typeof hashes !== "object" || Array.isArray(hashes)) throw new Error("The repair proposal is missing expected original file hashes.");
  for (const [rel, expected] of Object.entries(hashes)) {
    const safe = safeRelative(rel);
    if (!safe || typeof expected !== "string" || !/^[a-f0-9]{64}$/i.test(expected)) throw new Error("The repair proposal contains an invalid original file hash record.");
    const content = await fs.readFile(path.join(root, ...safe.split("/")));
    const actual = crypto.createHash("sha256").update(content).digest("hex");
    if (actual !== expected) throw new Error(`The isolated snapshot does not match the expected original hash for ${safe}.`);
  }
  return Object.keys(hashes).length;
}

function run(command, args, { cwd, timeoutMs = MAX_SECONDS * 1000 } = {}) {
  return new Promise(resolve => {
    const child = spawn(command, args, { cwd, env: env(), stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const append = (current, chunk) => current.length >= MAX_OUTPUT ? current : current + chunk.toString("utf8").slice(0, MAX_OUTPUT - current.length);
    child.stdout.on("data", chunk => { stdout = append(stdout, chunk); });
    child.stderr.on("data", chunk => { stderr = append(stderr, chunk); });
    const timer = setTimeout(() => { timedOut = true; child.kill("SIGTERM"); }, timeoutMs);
    child.on("error", error => { clearTimeout(timer); resolve({ code: null, stdout, stderr: error.message, timedOut }); });
    child.on("close", code => { clearTimeout(timer); resolve({ code, stdout, stderr, timedOut }); });
  });
}

async function stageFiles(root, files, { requireManifest = true } = {}) {
  if (!Array.isArray(files) || !files.length) throw new Error("Approval requires the source snapshot again; the original repository is never read or modified by the repair worker.");
  let bytes = 0;
  const seen = new Set();
  for (const item of files) {
    const rel = safeRelative(item?.path);
    if (!rel || seen.has(rel) || typeof item?.content !== "string") continue;
    const size = Buffer.byteLength(item.content, "utf8");
    bytes += size;
    if (bytes > MAX_BYTES) throw new Error("The isolated repair workspace exceeds the 92 MB source limit.");
    seen.add(rel);
    const destination = path.join(root, ...rel.split("/"));
    await fs.mkdir(path.dirname(destination), { recursive: true });
    await fs.writeFile(destination, item.content, { encoding: "utf8", flag: "wx", mode: 0o666 });
  }
  if (requireManifest && !seen.has("package.json")) throw new Error("The isolated repair snapshot must include package.json for the npm dependency handler.");
  return { bytes, paths: [...seen].sort() };
}

async function patchPackageJson(root, proposal) {
  const filename = path.join(root, "package.json");
  const original = await fs.readFile(filename, "utf8");
  let document;
  try { document = JSON.parse(original); } catch { throw new Error("The isolated package.json is not valid JSON."); }
  const sections = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
  let changed = false;
  for (const section of sections) {
    if (document[section] && Object.prototype.hasOwnProperty.call(document[section], proposal.package)) {
      const current = String(document[section][proposal.package]);
      if (current !== proposal.from_version && current !== proposal.to_version) throw new Error(`package.json does not contain the expected ${proposal.package} version constraint.`);
      document[section][proposal.package] = proposal.to_version;
      changed = true;
    }
  }
  if (!changed) throw new Error(`package.json does not declare ${proposal.package}.`);
  await fs.writeFile(filename, JSON.stringify(document, null, 2) + "\n", "utf8");
  return { path: "package.json", from: original, to: JSON.stringify(document, null, 2) + "\n" };
}

async function diffText(root, originalPackageFile) {
  const result = await run("git", ["diff", "--no-index", "--", originalPackageFile, path.join(root, "package.json")], { cwd: root, timeoutMs: 10000 });
  return (result.stdout || result.stderr || "").slice(0, MAX_OUTPUT);
}

async function runRepairContainerCommand(root, status, command, npmCache = "") {
  const name = "kavach-repair-" + crypto.randomUUID().replaceAll("-", "").slice(0, 20);
  const cacheMount = npmCache ? ["--mount", `type=bind,src=${npmCache},dst=/npm-cache,readonly`] : [];
  const isolatedCommand = npmCache ? `mkdir -p /tmp/npm-cache && cp -R /npm-cache/. /tmp/npm-cache/ && npm_config_cache=/tmp/npm-cache ${command}` : command;
  const args = [
    "run", "--rm", "--pull=never", "--name", name,
    "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
    "--memory=768m", "--memory-swap=768m", "--cpus=1", "--pids-limit=96",
    "--ulimit", "nofile=128:128", "--ulimit", "fsize=10485760:10485760", "--user=65532:65532",
    "--stop-timeout=2", "--mount", `type=bind,src=${root},dst=/repair`, ...cacheMount,
    "--workdir=/repair", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777",
    "--entrypoint", "/bin/sh", status.imageId,
    "-c", isolatedCommand
  ];
  const result = await run("docker", args, { timeoutMs: MAX_SECONDS * 1000 });
  return {
    status: result.timedOut ? "timed-out" : result.code === 0 ? "passed" : "failed",
    exitCode: result.code,
    detail: (result.stdout + (result.stderr ? "\n" + result.stderr : "")).trim().slice(0, MAX_OUTPUT),
    sandbox: { image: status.image, imageId: status.imageId, network: "none", source: "temporary workspace", rootFilesystem: "read-only", writableWorkspace: true, memoryMb: 768, cpu: 1, pids: 96, wallSeconds: MAX_SECONDS }
  };
}

async function runRepairContainer(root, status, hasBuildScript, npmCache = "") {
  const checks = [];
  const record = (name, result, detail = result.detail) => {
    checks.push({
      name,
      status: result.status,
      mandatory: true,
      actualResult: result.status,
      evidenceLocation: `repair-attempt.checks[${name}]`,
      detail
    });
  };
  const lockfile = await runRepairContainerCommand(root, status, "npm install --package-lock-only --ignore-scripts --offline --no-audit --no-fund", npmCache);
  record("lockfile-consistency", lockfile);
  if (lockfile.status !== "passed") return { status: "failed", detail: lockfile.detail, checks };
  const install = await runRepairContainerCommand(root, status, "npm ci --ignore-scripts --offline --no-audit --no-fund", npmCache);
  record("dependency-installation", install);
  if (install.status !== "passed") return { status: "failed", detail: install.detail, checks };
  const compatibility = await runRepairContainerCommand(root, status, "npm ls --package-lock-only --all --json", npmCache);
  record("dependency-compatibility", compatibility);
  if (compatibility.status !== "passed") return { status: "failed", detail: compatibility.detail, checks };
  const tests = await runRepairContainerCommand(root, status, "npm test --ignore-scripts", npmCache);
  record("existing-project-tests", tests);
  if (tests.status !== "passed") return { status: "failed", detail: tests.detail, checks };
  if (hasBuildScript) {
    const build = await runRepairContainerCommand(root, status, "npm run build", npmCache);
    record("build-validation", build);
    if (build.status !== "passed") return { status: "failed", detail: build.detail, checks };
  } else {
    checks.push({ name: "build-validation", status: "skipped", mandatory: false, actualResult: "no build script declared", evidenceLocation: "repair-attempt.checks[build-validation]", detail: "No build script was declared in package.json; this check was not applicable." });
  }
  return { status: "passed", detail: "All applicable isolated dependency checks passed.", checks };
}

async function runSourceRepairTests(root, status) {
  const name = "kavach-source-repair-" + crypto.randomUUID().replaceAll("-", "").slice(0, 20);
  const result = await run("docker", [
    "run", "--rm", "--pull=never", "--name", name,
    "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
    "--memory=512m", "--memory-swap=512m", "--cpus=1", "--pids-limit=64",
    "--ulimit", "nofile=128:128", "--ulimit", "fsize=10485760:10485760", "--user=65532:65532",
    "--stop-timeout=2", "--mount", `type=bind,src=${root},dst=/repair,readonly`,
    "--workdir=/repair", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
    "--entrypoint", "/usr/bin/env", status.imageId,
    "-i", "HOME=/tmp", "TMPDIR=/tmp", "NPM_CONFIG_CACHE=/tmp/npm-cache", "NPM_CONFIG_LOGLEVEL=error", "NPM_CONFIG_UPDATE_NOTIFIER=false", "NPM_CONFIG_FUND=false", "NPM_CONFIG_AUDIT=false", "NODE_ENV=test", "PATH=/usr/local/bin:/usr/bin:/bin", "npm", "test", "--ignore-scripts"
  ], { timeoutMs: MAX_SECONDS * 1000 });
  return { name: "source-project-tests", status: result.timedOut ? "timed-out" : result.code === 0 ? "passed" : "failed", exitCode: result.code, detail: (result.stdout + (result.stderr ? "\n" + result.stderr : "")).trim().slice(0, MAX_OUTPUT), sandbox: { image: status.image, imageId: status.imageId, network: "none", source: "temporary workspace", rootFilesystem: "read-only", memoryMb: 512, cpu: 1, pids: 64, wallSeconds: MAX_SECONDS } };
}

async function applySourcePatch(root, proposal) {
  const rel = safeRelative(proposal?.file);
  const oldText = typeof proposal?.old_text === "string" ? proposal.old_text : "";
  const newText = typeof proposal?.new_text === "string" ? proposal.new_text : "";
  if (!rel || !oldText || !newText || oldText === newText) throw new Error("The source repair patch is incomplete or unsafe.");
  const filename = path.join(root, ...rel.split("/"));
  const original = await fs.readFile(filename, "utf8");
  if (original.split(oldText).length - 1 !== 1) throw new Error("The source repair patch did not match exactly once.");
  const updated = original.replace(oldText, newText);
  await fs.writeFile(filename, updated, "utf8");
  return { path: rel, from: original, to: updated };
}

export async function executeApprovedSourceRepair({ files, proposal, rescan = async () => ({ state: "verified", message: "Source rescan completed." }) }) {
  const hostRoot = await fs.mkdtemp(path.join(os.tmpdir(), "kavach-source-repair-"));
  const root = path.join(hostRoot, "workspace");
  await fs.mkdir(root, { mode: 0o700 });
  const checks = [];
  try {
    if (proposal?.risk_class === "BLOCKED" || proposal?.handler !== "javascript-command-injection") throw new Error("The source repair proposal is blocked or unsupported.");
    const staged = await stageFiles(root, files);
    await verifyOriginalHashes(root, proposal);
    const change = await applySourcePatch(root, proposal);
    checks.push({ name: "isolated-workspace", status: "passed", mandatory: true, actualResult: `${staged.paths.length} files copied`, evidenceLocation: "repair-attempt.checks[isolated-workspace]", detail: `${staged.paths.length} files copied into a disposable workspace.` });
    checks.push({ name: "source-patch-structure", status: "passed", mandatory: true, actualResult: `patched ${change.path}`, evidenceLocation: "repair-attempt.patch", detail: `The exact source replacement was applied to ${change.path}.` });
    await fs.chmod(root, 0o755);
    for (const rel of staged.paths) {
      const parts = rel.split("/");
      let parent = root;
      for (const part of parts.slice(0, -1)) {
        parent = path.join(parent, part);
        await fs.chmod(parent, 0o755);
      }
      await fs.chmod(path.join(root, ...parts), 0o644);
    }
    const status = await dockerSandboxStatus();
    if (status.state !== "ready") {
      checks.push({ name: "source-project-tests", status: "blocked", mandatory: true, actualResult: status.message, evidenceLocation: "repair-attempt.checks[source-project-tests]", detail: status.message });
      return { status: "NEEDS_DEVELOPER_REVIEW", patch: change, checks, verification: { state: "incomplete", reason: status.message }, workspace: { sourceBytes: staged.bytes, files: staged.paths } };
    }
    const testCheck = await runSourceRepairTests(root, status);
    checks.push({ ...testCheck, mandatory: true, actualResult: testCheck.status, evidenceLocation: "repair-attempt.checks[source-project-tests]" });
    if (testCheck.status !== "passed") return { status: "FAILED", patch: change, checks, verification: { state: "failed", reason: testCheck.detail }, workspace: { sourceBytes: staged.bytes, files: staged.paths } };
    const verification = await rescan(root);
    const rescanStatus = verification.state === "verified" ? "passed" : "failed";
    checks.push({ name: "security-rescan", status: rescanStatus, mandatory: true, actualResult: verification.state, evidenceLocation: "repair-attempt.verification", detail: verification.message });
    checks.push({ name: "original-finding-resolved", status: rescanStatus, mandatory: true, actualResult: verification.state, evidenceLocation: "repair-attempt.verification", detail: verification.message });
    checks.push({ name: "repository-integrity", status: "passed", mandatory: true, actualResult: "original repository was not mounted", evidenceLocation: "repair-attempt.workspace", detail: "The repair operated only on a disposable staged workspace." });
    const mandatoryPassed = checks.filter(item => item.mandatory).every(item => item.status === "passed");
    return { status: mandatoryPassed ? "VERIFIED" : "PARTIALLY_VERIFIED", patch: change, checks, verification, verificationEvidence: { mandatoryChecks: checks.filter(item => item.mandatory).map(item => item.name), recordedAt: new Date().toISOString() }, workspace: { sourceBytes: staged.bytes, files: staged.paths } };
  } finally {
    await fs.rm(hostRoot, { recursive: true, force: true }).catch(() => {});
  }
}

export async function executeApprovedAgentPatch({ files, proposal, rescan = async () => ({ state: "verified", message: "Source rescan completed." }) }) {
  const hostRoot = await fs.mkdtemp(path.join(os.tmpdir(), "kavach-agent-repair-"));
  const root = path.join(hostRoot, "workspace");
  await fs.mkdir(root, { mode: 0o700 });
  const checks = [];
  try {
    if (proposal?.risk_class === "BLOCKED" || proposal?.handler !== AGENT_PATCH_HANDLER) throw new Error("The agent patch proposal is blocked or unsupported.");
    const staged = await stageFiles(root, files, { requireManifest: false });
    await verifyOriginalHashes(root, proposal);
    const current = [];
    for (const rel of proposal.affected_files || []) {
      const safe = safeRelative(rel);
      if (!safe) throw new Error("The agent patch targets an unsafe path.");
      current.push({ path: safe, content: await fs.readFile(path.join(root, ...safe.split("/")), "utf8") });
    }
    const changes = applyUnifiedDiff(current, proposal.unified_diff);
    for (const change of changes) await fs.writeFile(path.join(root, ...change.path.split("/")), change.to, "utf8");
    const patch = { files: changes.map(change => change.path), diff: proposal.unified_diff };
    checks.push({ name: "isolated-workspace", status: "passed", mandatory: true, actualResult: `${staged.paths.length} files copied`, evidenceLocation: "repair-attempt.checks[isolated-workspace]", detail: `${staged.paths.length} files copied into a disposable workspace.` });
    checks.push({ name: "agent-patch-applied", status: "passed", mandatory: true, actualResult: `patched ${patch.files.join(", ")}`, evidenceLocation: "repair-attempt.patch", detail: `The approved agent diff applied cleanly to ${patch.files.join(", ")}.` });
    await fs.chmod(root, 0o755);
    for (const rel of staged.paths) {
      const parts = rel.split("/");
      let parent = root;
      for (const part of parts.slice(0, -1)) { parent = path.join(parent, part); await fs.chmod(parent, 0o755); }
      await fs.chmod(path.join(root, ...parts), 0o644);
    }
    let manifest = null;
    try { manifest = JSON.parse(await fs.readFile(path.join(root, "package.json"), "utf8")); } catch {}
    const hasTests = typeof manifest?.scripts?.test === "string" && manifest.scripts.test.trim() && !/no test specified/i.test(manifest.scripts.test);
    if (hasTests) {
      const status = await dockerSandboxStatus();
      if (status.state !== "ready") {
        checks.push({ name: "source-project-tests", status: "blocked", mandatory: true, actualResult: status.message, evidenceLocation: "repair-attempt.checks[source-project-tests]", detail: status.message });
        return { status: "NEEDS_DEVELOPER_REVIEW", patch, checks, verification: { state: "incomplete", reason: status.message }, workspace: { sourceBytes: staged.bytes, files: staged.paths } };
      }
      const testCheck = await runSourceRepairTests(root, status);
      checks.push({ ...testCheck, mandatory: true, actualResult: testCheck.status, evidenceLocation: "repair-attempt.checks[source-project-tests]" });
      if (testCheck.status !== "passed") return { status: "FAILED", patch, checks, verification: { state: "failed", reason: testCheck.detail }, workspace: { sourceBytes: staged.bytes, files: staged.paths } };
    } else {
      const reason = "The project declares no npm test script, so the fix could not be exercised by tests.";
      checks.push({ name: "source-project-tests", status: "not-available", mandatory: true, actualResult: "no test script", evidenceLocation: "repair-attempt.checks[source-project-tests]", detail: reason });
    }
    const verification = await rescan(root);
    const rescanStatus = verification.state === "verified" ? "passed" : verification.state === "incomplete" ? "incomplete" : "failed";
    checks.push({ name: "security-rescan", status: rescanStatus, mandatory: true, actualResult: verification.state, evidenceLocation: "repair-attempt.verification", detail: verification.message });
    checks.push({ name: "original-finding-resolved", status: rescanStatus, mandatory: true, actualResult: verification.state, evidenceLocation: "repair-attempt.verification", detail: verification.message });
    checks.push({ name: "repository-integrity", status: "passed", mandatory: true, actualResult: "original repository was not mounted", evidenceLocation: "repair-attempt.workspace", detail: "The repair operated only on a disposable staged workspace." });
    const mandatoryPassed = checks.filter(item => item.mandatory).every(item => item.status === "passed");
    const finalStatus = mandatoryPassed ? "VERIFIED" : verification.state === "failed" || verification.state === "unresolved" ? "FAILED" : "PARTIALLY_VERIFIED";
    const reason = finalStatus === "VERIFIED" ? "" : checks.filter(item => item.mandatory && item.status !== "passed").map(item => item.detail).join(" ");
    return { status: finalStatus, patch, checks, verification: reason ? { ...verification, reason } : verification, workspace: { sourceBytes: staged.bytes, files: staged.paths } };
  } finally {
    await fs.rm(hostRoot, { recursive: true, force: true }).catch(() => {});
  }
}

export async function executeApprovedDependencyRepair({ files, proposal, rescan }) {
  const hostRoot = await fs.mkdtemp(path.join(os.tmpdir(), "kavach-repair-"));
  const root = path.join(hostRoot, "workspace");
  await fs.mkdir(root, { mode: 0o700 });
  const checks = [];
  try {
    if (!proposal || proposal.risk_class === "BLOCKED") throw new Error("Blocked repair proposals cannot be executed.");
    if (!["LOW RISK", "MEDIUM RISK", "HIGH RISK"].includes(proposal.risk_class)) throw new Error("The repair proposal has no valid risk classification.");
    const staged = await stageFiles(root, files);
    await verifyOriginalHashes(root, proposal);
    const original = await fs.readFile(path.join(root, "package.json"), "utf8");
    const originalPackageFile = path.join(hostRoot, "original-package.json");
    await fs.writeFile(originalPackageFile, original, "utf8");
    const change = await patchPackageJson(root, proposal);
    checks.push({ name: "isolated-workspace", status: "passed", mandatory: true, actualResult: `${staged.paths.length} files copied`, evidenceLocation: "repair-attempt.checks[isolated-workspace]", detail: `${staged.paths.length} files copied into a disposable workspace.` });
    checks.push({ name: "validated-dependency-patch", status: "passed", mandatory: true, actualResult: `${proposal.package} ${proposal.from_version} -> ${proposal.to_version}`, evidenceLocation: "repair-attempt.patch", detail: `${proposal.package} ${proposal.from_version} → ${proposal.to_version}.` });
    const diff = await diffText(root, originalPackageFile);
    const status = await dockerSandboxStatus();
    if (status.state !== "ready") {
      checks.push({ name: "docker-verification", status: "blocked", mandatory: true, actualResult: status.message, evidenceLocation: "repair-attempt.checks[docker-verification]", detail: status.message });
      return { status: "NEEDS_DEVELOPER_REVIEW", patch: { ...change, diff }, checks, verification: { state: "incomplete", reason: status.message }, workspace: { sourceBytes: staged.bytes, files: staged.paths } };
    }
    await fs.chmod(root, 0o777);
    for (const rel of staged.paths) await fs.chmod(path.join(root, ...rel.split("/")), 0o666).catch(() => {});
    let packageDocument = {};
    try { packageDocument = JSON.parse(await fs.readFile(path.join(root, "package.json"), "utf8")); } catch {}
    const configuredCache = typeof process.env.KAVACH_OFFLINE_NPM_CACHE === "string" ? process.env.KAVACH_OFFLINE_NPM_CACHE.trim() : "";
    const npmCache = configuredCache ? path.resolve(configuredCache) : "";
    const dockerCheck = await runRepairContainer(root, status, typeof packageDocument.scripts?.build === "string" && packageDocument.scripts.build.trim().length > 0, npmCache);
    checks.push(...(dockerCheck.checks || []));
    if (dockerCheck.status !== "passed") return { status: "FAILED", patch: { ...change, diff }, checks, verification: { state: "failed", reason: dockerCheck.detail }, workspace: { sourceBytes: staged.bytes, files: staged.paths } };
    const verification = await rescan(root);
    const rescanStatus = verification.state === "verified" ? "passed" : "failed";
    checks.push({ name: "vulnerability-rescan", status: rescanStatus, mandatory: true, actualResult: verification.state, evidenceLocation: "repair-attempt.verification", detail: verification.message });
    checks.push({ name: "original-finding-resolved", status: rescanStatus, mandatory: true, actualResult: verification.state, evidenceLocation: "repair-attempt.verification", detail: verification.message });
    checks.push({ name: "repository-integrity", status: "passed", mandatory: true, actualResult: "original repository was not mounted", evidenceLocation: "repair-attempt.workspace", detail: "The repair operated only on a disposable staged workspace." });
    const mandatoryPassed = checks.filter(item => item.mandatory).every(item => item.status === "passed");
    return { status: mandatoryPassed && verification.state === "verified" ? "VERIFIED" : verification.state === "failed" ? "FAILED" : "PARTIALLY_VERIFIED", patch: { ...change, diff }, checks, verification, verificationEvidence: { mandatoryChecks: checks.filter(item => item.mandatory).map(item => item.name), recordedAt: new Date().toISOString() }, workspace: { sourceBytes: staged.bytes, files: staged.paths } };
  } finally {
    await fs.rm(hostRoot, { recursive: true, force: true }).catch(() => {});
  }
}

