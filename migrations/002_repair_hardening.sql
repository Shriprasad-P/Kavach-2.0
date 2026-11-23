ALTER TABLE fieldnote_repair_jobs
  ADD COLUMN IF NOT EXISTS risk_class TEXT NOT NULL DEFAULT 'BLOCKED',
  ADD COLUMN IF NOT EXISTS approved_by TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS verification_evidence JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS fieldnote_repair_jobs_finding_idx
  ON fieldnote_repair_jobs (user_uid, finding_id, created_at DESC);

CREATE TABLE IF NOT EXISTS fieldnote_repair_notifications (
  id UUID PRIMARY KEY,
  user_uid TEXT NOT NULL,
  job_id UUID REFERENCES fieldnote_repair_jobs(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  message TEXT NOT NULL,
  read_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS fieldnote_repair_notifications_user_created_idx
  ON fieldnote_repair_notifications (user_uid, created_at DESC);
