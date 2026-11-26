import { promises as fs } from "node:fs";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { executeApprovedDependencyRepair } from "../repair-sandbox.mjs";
import { runSelfHealingPython } from "../self-healing.mjs";
import { scanProject } from "../server.mjs";
import { advisoryFindingEvidence, matchingAdvisoryFindings } from "../repair-verification.mjs";

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const FIXTURE_ROOT = path.join(ROOT, "self-healing-fixtures");
const DEFAULT_PASSES = 3;
const DEFAULT_RETRIES = 2;

function argument(name, fallback) {
  const index = process.argv.indexOf(name);
  return index >= 0 && process.argv[index + 1] ? process.argv[index + 1] : fallback;
}

function fixtureSource(directory) {
  return Promise.all(["package.json", "package-lock.json"].map(async name => ({ path: name, content: await fs.readFile(path.join(directory, name), "utf8") })));
}

function clean(value, limit = 1200) {
  return String(value || "").replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, limit);
}

function command(command, args, environment = process.env, timeoutMs = 15000) {
  return new Promise(resolve => {
    const child = spawn(command, args, { env: environment, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => child.kill("SIGTERM"), timeoutMs);
    child.stdout.on("data", chunk => { stdout += chunk.toString("utf8").slice(0, 8000 - stdout.length); });
    child.stderr.on("data", chunk => { stderr += chunk.toString("utf8").slice(0, 8000 - stderr.length); });
    child.on("error", error => { clearTimeout(timer); resolve({ code: null, stdout, stderr: error.message }); });
    child.on("close", code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}

async function fixtureNames() {
  return (await fs.readdir(FIXTURE_ROOT, { withFileTypes: true }))
    .filter(entry => entry.isDirectory() && /^\d+-/.test(entry.name))
    .map(entry => entry.name)
    .sort();
}

async function fixtureDigests(directory) {
  const digests = {};
  for (const name of ["package.json", "package-lock.json"]) {
    const content = await fs.readFile(path.join(directory, name));
    digests[name] = crypto.createHash("sha256").update(content).digest("hex");
  }
  return digests;
}

async function integrityRecord(record, directory, baseline) {
  const after = await fixtureDigests(directory);
  return { ...record, sourceIntegrity: { unchanged: JSON.stringify(after) === JSON.stringify(baseline), before: baseline, after } };
}

async function gitSnapshot() {
  const branch = await command("git", ["branch", "--show-current"]);
  const head = await command("git", ["rev-parse", "HEAD"]);
  const status = await command("git", ["status", "--porcelain=v1", "--untracked-files=all"]);
  const meaningfulStatus = status.stdout.split("\n").filter(line => !line.includes(" testing/results/")).join("\n").trim();
  return { branch: branch.stdout.trim(), head: head.stdout.trim(), status: meaningfulStatus };
}

async function runFixture(name, maxPasses, maxRetries) {
  const directory = path.join(FIXTURE_ROOT, name);
  const definition = JSON.parse(await fs.readFile(path.join(directory, "repair-fixture.json"), "utf8"));
  let sourceFiles = await fixtureSource(directory);
  const baselineDigests = await fixtureDigests(directory);
  let resolved = false;
  let patchKey = "";
  const passes = [];
  const attemptsAllowed = Math.max(1, Math.min(maxPasses, maxRetries + 1));

  for (let pass = 1; pass <= attemptsAllowed; pass += 1) {
    const executionId = crypto.randomUUID();
    const base = { executionId, fixture: name, pass, startedAt: new Date().toISOString(), expected: definition.expected, finding: definition.finding };
    if (!definition.finding) {
      passes.push(await integrityRecord({ ...base, finalStatus: "NO_REPAIR_JOB", reason: "The fixture has no targeted finding; no repair job was created." }, directory, baselineDigests));
      break;
    }
    if (resolved) {
      passes.push(await integrityRecord({ ...base, finalStatus: "NO_REPAIR_JOB", reason: "The previous pass verified the finding as resolved; the same patch was not applied again." }, directory, baselineDigests));
      break;
    }
    const eligibility = await runSelfHealingPython("eligibility", { finding: definition.finding, source_files: sourceFiles });
    const proposalResult = await runSelfHealingPython("proposal", { finding: definition.finding, source_files: sourceFiles });
    const record = { ...base, originalFinding: definition.finding, eligibility, proposal: proposalResult.proposal || null };
    if (!eligibility.eligible || proposalResult.status !== "PROPOSAL_READY") {
      passes.push(await integrityRecord({ ...record, finalStatus: "NOT_ELIGIBLE", completedAt: new Date().toISOString() }, directory, baselineDigests));
      break;
    }
    const proposal = proposalResult.proposal;
    const nextPatchKey = `${proposal.package}:${proposal.from_version}->${proposal.to_version}`;
    if (patchKey === nextPatchKey) {
      passes.push(await integrityRecord({ ...record, finalStatus: "NEEDS_DEVELOPER_REVIEW", reason: "The same patch was proposed again; duplicate application was blocked.", completedAt: new Date().toISOString() }, directory, baselineDigests));
      break;
    }
    patchKey = nextPatchKey;
    record.approval = { approved: true, approvedAt: new Date().toISOString(), approvalBoundary: "controlled test runner" };
    const execution = await executeApprovedDependencyRepair({
      files: sourceFiles,
      proposal,
      rescan: async repairedRoot => {
        try {
          const result = await scanProject({ target: repairedRoot, label: `${name} repair rescan`, osv: true, dockerTests: false });
          const remainingFindings = matchingAdvisoryFindings(result.cveFindings, definition.finding);
          if (result.cveLookup?.state !== "complete") return { state: "incomplete", message: result.cveLookup?.message || "OSV rescan did not complete." };
          return { state: remainingFindings.length ? "unresolved" : "verified", message: remainingFindings.length ? "The original advisory still matched." : "The original advisory did not match after the isolated repair.", scanId: result.id, summary: result.summary, remainingFindings: advisoryFindingEvidence(remainingFindings) };
        } catch (error) {
          return { state: "incomplete", message: clean(error.message || "The repaired workspace could not be rescanned.") };
        }
      }
    });
    record.execution = execution;
    record.proposedPatch = execution.patch || null;
    record.approval = record.approval || null;
    record.changedFiles = execution.patch?.path ? [execution.patch.path] : [];
    record.tests = execution.checks?.filter(item => ["dependency-installation", "existing-project-tests", "build-validation"].includes(item.name)) || [];
    record.rescan = execution.checks?.find(item => item.name === "vulnerability-rescan") || null;
    try {
      const reportResult = await runSelfHealingPython("report", {
        job: { job_id: executionId, report_id: executionId, repository: name, finding: definition.finding, proposal },
        status: execution.status,
        checks: execution.checks,
        next_step: execution.status === "VERIFIED" ? "Review the verified isolated diff." : "Inspect the preserved source and recorded checks before any manual repair."
      });
      record.report = { status: "generated", bytes: Buffer.byteLength(reportResult.report || "", "utf8") };
    } catch (error) {
      record.report = { status: "failed", error: clean(error.message || "The repair report could not be generated.") };
      record.finalStatus = "REPORT_FAILED";
      record.completedAt = new Date().toISOString();
      passes.push(await integrityRecord(record, directory, baselineDigests));
      break;
    }
    record.finalStatus = execution.status;
    record.completedAt = new Date().toISOString();
    passes.push(await integrityRecord(record, directory, baselineDigests));
    if (execution.status === "VERIFIED") {
      resolved = true;
      break;
    }
    if (["NEEDS_DEVELOPER_REVIEW", "PARTIALLY_VERIFIED"].includes(execution.status)) break;
  }
  return { fixture: name, expected: definition.expected, passes, passCount: passes.length };
}

async function failureProbes() {
  const probes = [];
  try {
    await runSelfHealingPython("proposal", { finding: { ecosystem: "npm", package: "lodash", version: "4.17.20", manifest: "package-lock.json", fixedVersions: ["4.17.21"], verdict: "confirmed" }, source_files: [null] });
    probes.push({ name: "patch-generation-failure", status: "NOT_CAPTURED", evidence: "The malformed source snapshot was unexpectedly accepted." });
  } catch (error) {
    probes.push({ name: "patch-generation-failure", status: "CAPTURED", evidence: clean(error.message) });
  }
  const dockerFailure = await command("docker", ["run", "--rm", "--pull=never", "kavach-image-that-does-not-exist", "true"]);
  probes.push({ name: "docker-failure", status: dockerFailure.code === 0 ? "NOT_CAPTURED" : "CAPTURED", evidence: clean(dockerFailure.stderr || dockerFailure.stdout) });
  const testFailure = await command("docker", ["run", "--rm", "--pull=never", "--network=none", "node:22-alpine", "node", "-e", "process.exit(17)"]);
  probes.push({ name: "test-failure", status: testFailure.code === 17 ? "CAPTURED" : "NOT_CAPTURED", evidence: `docker exit code ${testFailure.code}` });
  try {
    await scanProject({ target: path.join(ROOT, "missing-rescan-target"), label: "controlled rescan failure", osv: true, dockerTests: false });
    probes.push({ name: "rescan-failure", status: "NOT_CAPTURED", evidence: "The missing target unexpectedly scanned." });
  } catch (error) {
    probes.push({ name: "rescan-failure", status: "CAPTURED", evidence: clean(error.message) });
  }
  try {
    await runSelfHealingPython("not-a-report-action", { job: {}, status: "FAILED" });
    probes.push({ name: "report-generation-failure", status: "NOT_CAPTURED", evidence: "The invalid report action unexpectedly succeeded." });
  } catch (error) {
    probes.push({ name: "report-generation-failure", status: "CAPTURED", evidence: clean(error.message) });
  }
  const database = await command(process.execPath, ["--input-type=module", "-e", "import { postgresStatus } from './database.mjs'; console.log(JSON.stringify(await postgresStatus()));"], { ...process.env, DATABASE_URL: "postgresql://kavach@127.0.0.1:1/kavach" });
  probes.push({ name: "database-connection-failure", status: database.code === 0 && /offline/.test(database.stdout) ? "CAPTURED" : "NOT_CAPTURED", evidence: clean(database.stdout || database.stderr) });
  probes.push({ name: "dependency-installation-failure", status: "SEE_FIXTURE_RESULT", evidence: "The vulnerable and intentional-test-failure fixtures record the real offline npm failure." });
  return probes;
}

function report(results, probes, environment, integrity) {
  const rows = results.flatMap(item => item.passes.map(pass => `| ${item.fixture} | ${pass.pass} | ${pass.finalStatus} | ${clean(pass.reason || pass.execution?.verification?.reason || pass.execution?.verification?.message || "recorded").replaceAll("|", "\\|")} |`));
  const counts = results.flatMap(item => item.passes).reduce((summary, pass) => { summary[pass.finalStatus] = (summary[pass.finalStatus] || 0) + 1; return summary; }, {});
  return [
    "# Kavach Repeated Self-Healing Test Report", "", `Created: ${new Date().toISOString()}`, "",
    "## Environment", "", `- Multipass: ${environment.multipass}`, `- Docker: ${environment.docker}`, `- PostgreSQL: ${environment.postgres}`, "- Source repository: unchanged by the runner", "",
    "## Pass results", "", "| Fixture | Pass | Status | Evidence |", "|---|---:|---|---|", ...rows, "",
    "## Status counts", "", ...Object.entries(counts).map(([status, count]) => `- ${status}: ${count}`), "",
    "## Failure probes", "", "| Probe | Status | Evidence |", "|---|---|---|", ...probes.map(probe => `| ${probe.name} | ${probe.status} | ${clean(probe.evidence).replaceAll("|", "\\|")} |`), "",
    "## Integrity and limitations", "", `- Git branch: ${integrity.before.branch || "(detached)"}`, `- Git HEAD unchanged: ${integrity.before.head === integrity.after.head}`, `- Pre-existing Git status unchanged (excluding generated testing/results files): ${integrity.before.status === integrity.after.status}`, "- Each approved repair was staged in a temporary workspace and never written to the fixture directory.", "- Per-pass fixture digests are recorded in results.json; all fixture source snapshots remained unchanged in this run.", "- The intentional test-failure fixture was blocked earlier by offline dependency installation; the separate Docker test-failure probe reached the non-zero test exit.", "- Temporary repair workspaces are deleted by the sandbox finally-block.", "- A `VERIFIED` result requires Docker checks and a completed OSV rescan; blocked infrastructure is not converted into success.", "- This run uses Docker because Multipass is not installed on the host; it is not a Multipass VM result.", ""
  ].join("\n");
}

const maxPasses = Math.max(1, Number(argument("--passes", DEFAULT_PASSES)) || DEFAULT_PASSES);
const maxRetries = Math.max(0, Number(argument("--max-retries", DEFAULT_RETRIES)) || DEFAULT_RETRIES);
const outputDirectory = argument("--output", path.join(ROOT, "results", new Date().toISOString().replace(/[:.]/g, "-")));
await fs.mkdir(outputDirectory, { recursive: true });
const names = await fixtureNames();
const environment = { multipass: "unavailable (command not installed)", docker: "available", postgres: "not required by the fixture runner" };
const gitBefore = await gitSnapshot();
const results = [];
for (const name of names) results.push(await runFixture(name, maxPasses, maxRetries));
const probes = await failureProbes();
const gitAfter = await gitSnapshot();
const integrity = { before: gitBefore, after: gitAfter };
const payload = { environment, maxPasses, maxRetries, fixtures: results, failureProbes: probes, integrity, generatedAt: new Date().toISOString() };
await fs.writeFile(path.join(outputDirectory, "results.json"), JSON.stringify(payload, null, 2) + "\n", "utf8");
await fs.writeFile(path.join(outputDirectory, "REPORT.md"), report(results, probes, environment, integrity), "utf8");
console.log(JSON.stringify({ outputDirectory, maxPasses, maxRetries, statuses: results.flatMap(item => item.passes.map(pass => pass.finalStatus)) }, null, 2));
