CREATE TABLE IF NOT EXISTS fieldnote_repair_jobs (
  id UUID PRIMARY KEY,
  user_uid TEXT NOT NULL,
  scan_run_id UUID NOT NULL REFERENCES fieldnote_scan_runs(id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL,
  repository_name TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('INTAKED', 'ANALYZING', 'NOT_ELIGIBLE', 'PROPOSAL_READY', 'AWAITING_APPROVAL', 'APPROVED', 'APPLYING', 'VERIFYING', 'VERIFIED', 'FAILED', 'PARTIALLY_VERIFIED', 'NEEDS_DEVELOPER_REVIEW')),
  finding JSONB NOT NULL DEFAULT '{}'::jsonb,
  eligibility JSONB NOT NULL DEFAULT '{}'::jsonb,
  proposal JSONB,
  source_ref JSONB NOT NULL DEFAULT '{}'::jsonb,
  report_markdown TEXT NOT NULL DEFAULT '',
  error_message TEXT NOT NULL DEFAULT '',
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  approved_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  UNIQUE (user_uid, scan_run_id, finding_id)
);

CREATE INDEX IF NOT EXISTS fieldnote_repair_jobs_user_created_idx
  ON fieldnote_repair_jobs (user_uid, created_at DESC);

CREATE TABLE IF NOT EXISTS fieldnote_repair_attempts (
  id UUID PRIMARY KEY,
  job_id UUID NOT NULL REFERENCES fieldnote_repair_jobs(id) ON DELETE CASCADE,
  status TEXT NOT NULL,
  patch JSONB NOT NULL DEFAULT '{}'::jsonb,
  checks JSONB NOT NULL DEFAULT '[]'::jsonb,
  verification JSONB NOT NULL DEFAULT '{}'::jsonb,
  report_markdown TEXT NOT NULL DEFAULT '',
  error_message TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS fieldnote_repair_attempts_job_created_idx
  ON fieldnote_repair_attempts (job_id, created_at DESC);
