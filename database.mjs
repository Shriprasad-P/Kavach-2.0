import pg from "pg";
import { promises as fs } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const { Pool } = pg;
let pool;
const ROOT = path.dirname(fileURLToPath(import.meta.url));

function localDatabaseUrl(value = process.env.DATABASE_URL) {
  if (!value) return null;
  let url;
  try { url = new URL(value); } catch { throw new Error("DATABASE_URL must be a PostgreSQL connection URL."); }
  const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!/^postgres(?:ql)?$/.test(url.protocol.replace(/:$/, "")) || !["localhost", "127.0.0.1", "::1"].includes(hostname)) {
    throw new Error("For this private workspace, PostgreSQL must be on this device (localhost, 127.0.0.1, or ::1).");
  }
  return value;
}

function getPool() {
  const connectionString = localDatabaseUrl();
  if (!connectionString) return null;
  if (!pool) pool = new Pool({ connectionString, max: 5, idleTimeoutMillis: 10000, connectionTimeoutMillis: 3000, allowExitOnIdle: true });
  return pool;
}

export function postgresConfigured() {
  try { return Boolean(localDatabaseUrl()); } catch { return false; }
}

export async function initializePostgres() {
  const client = getPool();
  if (!client) return { state: "not-configured", message: "Set DATABASE_URL to a PostgreSQL service on this device." };
  await client.query(`
    CREATE TABLE IF NOT EXISTS fieldnote_scan_runs (
      id UUID PRIMARY KEY,
      user_uid TEXT NOT NULL,
      project_name TEXT NOT NULL,
      source_kind TEXT NOT NULL CHECK (source_kind IN ('git', 'folder')),
      source_url TEXT,
      source_ref TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      summary JSONB NOT NULL,
      report_markdown TEXT NOT NULL,
      cve_findings JSONB NOT NULL DEFAULT '[]'::jsonb,
      source_findings JSONB NOT NULL DEFAULT '[]'::jsonb,
      coverage JSONB NOT NULL DEFAULT '{}'::jsonb,
      audit_artifacts JSONB NOT NULL DEFAULT '{}'::jsonb,
      full_result JSONB NOT NULL DEFAULT '{}'::jsonb
    )
  `);
  await client.query("ALTER TABLE fieldnote_scan_runs ADD COLUMN IF NOT EXISTS full_result JSONB NOT NULL DEFAULT '{}'::jsonb");
  await client.query("CREATE INDEX IF NOT EXISTS fieldnote_scan_runs_user_created_idx ON fieldnote_scan_runs (user_uid, created_at DESC)");
  await applyMigrations(client);
  return { state: "connected", message: "Local PostgreSQL is ready." };
}

async function applyMigrations(client) {
  await client.query(`
    CREATE TABLE IF NOT EXISTS fieldnote_schema_migrations (
      version TEXT PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  const directory = path.join(ROOT, "migrations");
  const files = (await fs.readdir(directory).catch(() => [])).filter(name => /^\d+_[a-z0-9_-]+\.sql$/i.test(name)).sort();
  for (const filename of files) {
    const version = filename.split("_")[0];
    const applied = await client.query("SELECT 1 FROM fieldnote_schema_migrations WHERE version = $1", [version]);
    if (applied.rowCount) continue;
    const sql = await fs.readFile(path.join(directory, filename), "utf8");
    await client.query("BEGIN");
    try {
      await client.query(sql);
      await client.query("INSERT INTO fieldnote_schema_migrations (version) VALUES ($1)", [version]);
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});
      throw error;
    }
  }
}

export async function postgresStatus() {
  try {
    const client = getPool();
    if (!client) return { state: "not-configured", message: "PostgreSQL is not configured." };
    await client.query("SELECT 1");
    return { state: "connected", message: "Local PostgreSQL is connected." };
  } catch (error) {
    return { state: "offline", message: error.message.slice(0, 240) };
  }
}

export async function saveScanRun(userUid, result) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured. Add a local DATABASE_URL before saving review history.");
  const source = result.source || {};
  await client.query(
    `INSERT INTO fieldnote_scan_runs
      (id, user_uid, project_name, source_kind, source_url, source_ref, summary, report_markdown,
       cve_findings, source_findings, coverage, audit_artifacts, full_result)
     VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9::jsonb, $10::jsonb, $11::jsonb, $12::jsonb, $13::jsonb)`,
    [
      result.id, userUid, String(source.label || "Project review").slice(0, 180),
      source.kind === "git" ? "git" : "folder", source.kind === "git" ? String(source.url || "").slice(0, 1000) : null,
      String(source.revision || "").slice(0, 180) || null, JSON.stringify(result.summary || {}),
      String(result.report || "").slice(0, 4_000_000), JSON.stringify(result.cveFindings || []),
      JSON.stringify(result.sourceFindings || []), JSON.stringify(result.coverage || {}),
      JSON.stringify(result.audit?.artifacts || {}), JSON.stringify(result)
    ]
  );
}

export async function listScanRuns(userUid, limit = 50) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const result = await client.query(
    `SELECT id, project_name, source_kind, source_url, source_ref, created_at, summary,
            full_result->'sandbox' AS sandbox, full_result->'cveLookup' AS cve_lookup
     FROM fieldnote_scan_runs WHERE user_uid = $1 ORDER BY created_at DESC LIMIT $2`,
    [userUid, Math.max(1, Math.min(100, Number(limit) || 50))]
  );
  return result.rows;
}

export async function listDashboardFindings(userUid, limit = 500) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const result = await client.query(
    `SELECT id, project_name, source_kind, source_url, created_at, summary, cve_findings, source_findings
       FROM fieldnote_scan_runs WHERE user_uid = $1 ORDER BY created_at DESC LIMIT $2`,
    [userUid, Math.max(1, Math.min(1000, Number(limit) || 500))]
  );
  return result.rows;
}

export async function listPriorScanRuns(userUid, source) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const kind = source?.kind === "git" ? "git" : "folder";
  const url = kind === "git" ? String(source?.url || "").slice(0, 1000) : null;
  const projectName = String(source?.label || "Project review").slice(0, 180);
  const result = await client.query(
    `SELECT id, project_name, source_kind, source_url, source_ref, created_at,
            jsonb_build_object(
              'id', full_result->>'id',
              'source', full_result->'source',
              'audit', jsonb_build_object(
                'metadata', full_result->'audit'->'metadata',
                'coverage_ledger', full_result->'audit'->'coverage_ledger',
                'findings', full_result->'audit'->'findings',
                'artifacts', jsonb_build_object('run-metadata.json', full_result->'audit'->'artifacts'->'run-metadata.json')
              )
            ) AS full_result
     FROM fieldnote_scan_runs
     WHERE user_uid = $1 AND source_kind = $2
       AND (($2 = 'git' AND source_url = $3) OR
            ($2 = 'folder' AND project_name = $4 AND
             ($5::text IS NULL OR full_result->'source'->>'identity' = $5)))
     ORDER BY created_at DESC`,
    [userUid, kind, url, projectName, source?.identity ? String(source.identity).slice(0, 1000) : null]
  );
  return result.rows;
}

export async function getScanRun(userUid, runId) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const result = await client.query(
    `SELECT id, project_name, source_kind, source_url, source_ref, created_at, summary,
            report_markdown, cve_findings, source_findings, coverage, audit_artifacts, full_result
     FROM fieldnote_scan_runs WHERE user_uid = $1 AND id = $2`,
    [userUid, runId]
  );
  return result.rows[0] || null;
}

export async function deleteScanRun(userUid, runId) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const result = await client.query(
    `DELETE FROM fieldnote_scan_runs WHERE user_uid = $1 AND id = $2 RETURNING id`,
    [userUid, runId]
  );
  return result.rowCount > 0;
}

export async function updateScanTriage(userUid, runId, findingId, triageEntry) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const row = await getScanRun(userUid, runId);
  if (!row) return null;
  const fullResult = row.full_result && typeof row.full_result === "object" ? row.full_result : {};
  const triage = fullResult.triage && typeof fullResult.triage === "object" ? { ...fullResult.triage } : {};
  if (!triageEntry || (!triageEntry.status && !triageEntry.note)) {
    delete triage[findingId];
  } else {
    triage[findingId] = {
      status: String(triageEntry.status || "needs_validation").slice(0, 40),
      note: String(triageEntry.note || "").slice(0, 600),
      updatedAt: new Date().toISOString()
    };
  }
  fullResult.triage = triage;
  await client.query(
    `UPDATE fieldnote_scan_runs SET full_result = $1::jsonb WHERE user_uid = $2 AND id = $3`,
    [JSON.stringify(fullResult), userUid, runId]
  );
  return triage;
}

const INACTIVE_REPAIR_STATUSES = new Set(["NOT_ELIGIBLE", "NEEDS_DEVELOPER_REVIEW", "FAILED", "PARTIALLY_VERIFIED"]);

export async function createRepairJob(userUid, input, { replaceInactive = false } = {}) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const duplicate = await client.query(
    `SELECT id, status FROM fieldnote_repair_jobs
     WHERE user_uid = $1 AND scan_run_id = $2 AND finding_id = $3
     ORDER BY created_at DESC LIMIT 1`,
    [userUid, input.scanRunId, input.findingId]
  );
  const existing = duplicate.rows[0];
  if (existing && replaceInactive && INACTIVE_REPAIR_STATUSES.has(existing.status)) {
    // A new proposal (e.g. an agent fix) replaces a finished, unsuccessful one. The attempt counter is kept, so the
    // per-finding attempt limit still applies; earlier attempts stay in fieldnote_repair_attempts.
    await client.query(
      `UPDATE fieldnote_repair_jobs SET status = $3, finding = $4::jsonb, eligibility = $5::jsonb, proposal = $6::jsonb, source_ref = $7::jsonb,
         risk_class = $8, approved_by = '', approved_at = NULL, completed_at = NULL, error_message = '', report_markdown = '',
         verification_evidence = '{}'::jsonb, updated_at = NOW()
       WHERE user_uid = $1 AND id = $2`,
      [userUid, existing.id, String(input.status || "INTAKED"), JSON.stringify(input.finding || {}), JSON.stringify(input.eligibility || {}), JSON.stringify(input.proposal || null), JSON.stringify(input.source || {}), String(input.riskClass || input.proposal?.risk_class || "BLOCKED")]
    );
    return { duplicate: false, replaced: true, id: existing.id, status: input.status || "INTAKED" };
  }
  if (existing) return { duplicate: true, ...existing };
  const id = input.id;
  await client.query(
    `INSERT INTO fieldnote_repair_jobs
      (id, user_uid, scan_run_id, finding_id, repository_name, status, finding, eligibility, proposal, source_ref, risk_class)
     VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::jsonb, $9::jsonb, $10::jsonb, $11)`,
    [id, userUid, input.scanRunId, String(input.findingId).slice(0, 240), String(input.repositoryName || "Project review").slice(0, 180),
      String(input.status || "INTAKED"), JSON.stringify(input.finding || {}), JSON.stringify(input.eligibility || {}), JSON.stringify(input.proposal || null), JSON.stringify(input.source || {}), String(input.riskClass || input.proposal?.risk_class || "BLOCKED")]
  );
  return { duplicate: false, id, status: input.status || "INTAKED" };
}

export async function getRepairJob(userUid, jobId) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const result = await client.query("SELECT * FROM fieldnote_repair_jobs WHERE user_uid = $1 AND id = $2", [userUid, jobId]);
  return result.rows[0] || null;
}

export async function findRepairJobForFinding(userUid, scanRunId, findingId) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const result = await client.query(
    "SELECT * FROM fieldnote_repair_jobs WHERE user_uid = $1 AND scan_run_id = $2 AND finding_id = $3 ORDER BY created_at DESC LIMIT 1",
    [userUid, scanRunId, String(findingId || "").slice(0, 240)]
  );
  return result.rows[0] || null;
}

export async function listRepairJobs(userUid, limit = 50) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const result = await client.query(
    `SELECT id, scan_run_id, finding_id, repository_name, status, risk_class, eligibility, proposal,
            verification_evidence, created_at, updated_at, approved_at, completed_at, error_message
     FROM fieldnote_repair_jobs WHERE user_uid = $1 ORDER BY created_at DESC LIMIT $2`,
    [userUid, Math.max(1, Math.min(100, Number(limit) || 50))]
  );
  return result.rows;
}

export async function updateRepairJob(userUid, jobId, patch) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const fields = [];
  const values = [userUid, jobId];
  const add = (name, value, cast = "") => { values.push(value); fields.push(`${name} = $${values.length}${cast}`); };
  if (patch.status) add("status", String(patch.status));
  if (patch.eligibility !== undefined) add("eligibility", JSON.stringify(patch.eligibility), "::jsonb");
  if (patch.proposal !== undefined) add("proposal", JSON.stringify(patch.proposal), "::jsonb");
  if (patch.riskClass !== undefined) add("risk_class", String(patch.riskClass));
  if (patch.verificationEvidence !== undefined) add("verification_evidence", JSON.stringify(patch.verificationEvidence), "::jsonb");
  if (patch.approvedBy !== undefined) add("approved_by", String(patch.approvedBy).slice(0, 320));
  if (patch.sourceRef !== undefined) add("source_ref", JSON.stringify(patch.sourceRef), "::jsonb");
  if (patch.reportMarkdown !== undefined) add("report_markdown", String(patch.reportMarkdown));
  if (patch.errorMessage !== undefined) add("error_message", String(patch.errorMessage).slice(0, 4000));
  if (patch.approvedAt) add("approved_at", patch.approvedAt);
  if (patch.completedAt) add("completed_at", patch.completedAt);
  if (!fields.length) return getRepairJob(userUid, jobId);
  fields.push("updated_at = NOW()");
  const result = await client.query(`UPDATE fieldnote_repair_jobs SET ${fields.join(", ")} WHERE user_uid = $1 AND id = $2 RETURNING *`, values);
  return result.rows[0] || null;
}

// Approval is a compare-and-set operation. This prevents two simultaneous
// requests from both starting the same repair attempt.
export async function claimRepairJob(userUid, jobId, approvedBy, maxAttempts = 3) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const result = await client.query(
    `UPDATE fieldnote_repair_jobs
        SET status = 'APPROVED', approved_at = NOW(), approved_by = $3, updated_at = NOW()
      WHERE user_uid = $1 AND id = $2 AND status = 'AWAITING_APPROVAL' AND attempts < $4
      RETURNING *`,
    [userUid, jobId, String(approvedBy || "").slice(0, 320), Math.max(1, Math.min(3, Number(maxAttempts) || 3))]
  );
  return result.rows[0] || null;
}

export async function createRepairAttempt(userUid, jobId, attempt) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const job = await getRepairJob(userUid, jobId);
  if (!job) return null;
  const result = await client.query(
    `INSERT INTO fieldnote_repair_attempts
      (id, job_id, status, patch, checks, verification, report_markdown, error_message)
     VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, $6::jsonb, $7, $8)
     RETURNING *`,
    [attempt.id, jobId, String(attempt.status || "APPLYING"), JSON.stringify(attempt.patch || {}), JSON.stringify(attempt.checks || []), JSON.stringify(attempt.verification || {}), String(attempt.reportMarkdown || ""), String(attempt.errorMessage || "").slice(0, 4000)]
  );
  await client.query("UPDATE fieldnote_repair_jobs SET attempts = attempts + 1, updated_at = NOW() WHERE id = $1", [jobId]);
  return result.rows[0] || null;
}

export async function listRepairAttempts(userUid, jobId) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const job = await getRepairJob(userUid, jobId);
  if (!job) return null;
  const result = await client.query("SELECT * FROM fieldnote_repair_attempts WHERE job_id = $1 ORDER BY created_at DESC", [jobId]);
  return result.rows;
}

export async function listRepairKnowledge(userUid, finding, limit = 8) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const advisory = String(finding?.advisoryId || finding?.id || "").slice(0, 240);
  const packageName = String(finding?.package || "").slice(0, 240);
  const result = await client.query(
    `SELECT id, status, risk_class, proposal, verification_evidence, error_message, created_at, completed_at
       FROM fieldnote_repair_jobs
      WHERE user_uid = $1
        AND (finding->>'advisoryId' = $2 OR finding->>'id' = $2 OR finding->>'package' = $3)
      ORDER BY created_at DESC LIMIT $4`,
    [userUid, advisory, packageName, Math.max(1, Math.min(20, Number(limit) || 8))]
  );
  return result.rows.map(row => ({
    id: row.id, status: row.status, riskClass: row.risk_class,
    proposal: row.proposal, verificationEvidence: row.verification_evidence,
    error: row.error_message, createdAt: row.created_at, completedAt: row.completed_at
  }));
}

export async function createRepairNotification(userUid, input) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const result = await client.query(
    `INSERT INTO fieldnote_repair_notifications (id, user_uid, job_id, kind, message)
     VALUES ($1, $2, $3, $4, $5) RETURNING *`,
    [input.id, userUid, input.jobId || null, String(input.kind || "repair").slice(0, 60), String(input.message || "").slice(0, 1000)]
  );
  return result.rows[0];
}

export async function listRepairNotifications(userUid, limit = 50) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const result = await client.query(
    `SELECT id, job_id, kind, message, read_at, created_at
       FROM fieldnote_repair_notifications
      WHERE user_uid = $1 ORDER BY created_at DESC LIMIT $2`,
    [userUid, Math.max(1, Math.min(100, Number(limit) || 50))]
  );
  return result.rows;
}

export async function repairMetrics(userUid) {
  const client = getPool();
  if (!client) throw new Error("PostgreSQL is not configured.");
  const totals = await client.query(
    `SELECT COUNT(*)::int AS total,
            COUNT(*) FILTER (WHERE status = 'VERIFIED')::int AS successful,
            COUNT(*) FILTER (WHERE status = 'FAILED')::int AS failed,
            COUNT(*) FILTER (WHERE status IN ('AWAITING_APPROVAL','APPROVED','APPLYING','VERIFYING'))::int AS awaiting_approval,
            COUNT(*) FILTER (WHERE status IN ('PARTIALLY_VERIFIED','NEEDS_DEVELOPER_REVIEW'))::int AS review_required,
            COALESCE(AVG(EXTRACT(EPOCH FROM (completed_at - created_at))) FILTER (WHERE completed_at IS NOT NULL), 0)::float AS average_seconds,
            (COUNT(*) - COUNT(DISTINCT finding_id))::int AS repeated_findings
       FROM fieldnote_repair_jobs WHERE user_uid = $1`, [userUid]
  );
  const categories = await client.query(
    `SELECT COALESCE(finding->>'category', 'dependency') AS category, COUNT(*)::int AS count
       FROM fieldnote_repair_jobs WHERE user_uid = $1 GROUP BY 1 ORDER BY 1`, [userUid]
  );
  const languages = await client.query(
    `SELECT COALESCE(finding->>'language', 'npm') AS language, COUNT(*)::int AS count
       FROM fieldnote_repair_jobs WHERE user_uid = $1 GROUP BY 1 ORDER BY 1`, [userUid]
  );
  return { ...totals.rows[0], byCategory: categories.rows, byLanguage: languages.rows };
}
