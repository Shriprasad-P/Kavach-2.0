# Kavach Self-Healing Phases 11–15

## Scope

Phases 11–15 harden the existing approval-gated npm dependency repair workflow. They do not add a separate application and they do not merge repairs into the original repository.

## Phase 11 — Safety and risk management

- Every eligibility decision now includes `LOW RISK`, `MEDIUM RISK`, `HIGH RISK`, or `BLOCKED`.
- Unsupported, unconfirmed, missing-fixed-version, and incompatible findings are `BLOCKED`.
- Blocked proposals are rejected both by the Python engine and by the Node repair worker.
- Repair proposals carry a maximum of three attempts and a 120-second execution limit.
- Approval records the approving Firebase user ID.
- Approval uses an atomic PostgreSQL compare-and-set claim, so concurrent approvals cannot start the same job or bypass the retry limit.
- Source files are still restricted to `package.json`, supported npm lockfiles, and safe relative paths.
- Temporary workspaces are removed in a `finally` cleanup path after success or failure.
- Duplicate jobs for the same user, scan, and finding are not created.

## Phase 12 — Verification evidence

Repair checks now record a check name, status, actual result, mandatory flag, and evidence location. A repair can only become `VERIFIED` when all mandatory checks pass and the OSV rescan reports `verified`.

The dependency handler separately records lockfile consistency, dependency installation, compatibility, existing tests, applicable build validation, vulnerability rescan, original-finding resolution, and disposable-workspace integrity. Builds are run only when the staged package declares a build script; otherwise the build check is recorded as not applicable.

## Phase 13 — Repair intelligence

The proposal endpoint reads recent repair jobs for the same advisory or package and attaches the history as context. History is advisory evidence only; current eligibility and verification are always rerun. No model training is claimed or performed.

## Phase 14 — Notifications and review

Local PostgreSQL notifications are recorded for proposal approval, repair start, success, failure, rejection, and developer review. Authenticated clients can read them from:

```text
GET /api/repair-notifications
```

No GitHub issue, pull request, email, or external notification is created automatically.

## Phase 15 — Security and reliability audit

Verified controls:

- Localhost-only request and same-origin checks.
- Firebase-authenticated repair routes.
- Parameterized PostgreSQL queries.
- Exact OSV evidence required for eligibility.
- Approval required before execution.
- Path traversal and sensitive-file filtering in staging.
- Docker network disabled, read-only root filesystem, dropped capabilities, resource limits, and no image pulling.
- Original repository is never used as the repair workspace.
- Failure statuses are preserved and are not converted into `VERIFIED`.
- Temporary workspace cleanup runs after every attempt.

## Actual verification

- Python self-healing tests: 15 passed.
- Node test suite: 82 passed.
- Live PostgreSQL concurrency check: two simultaneous approvals produced exactly one `APPROVED` claim; the temporary test rows were deleted afterward.
- Syntax checks for server, database, repair sandbox, and frontend: passed.
- `git diff --check`: passed.
- Docker status endpoint: `ready`.
- PostgreSQL migration: verified columns `risk_class`, `approved_by`, and `verification_evidence`, plus `fieldnote_repair_notifications`.
- Controlled repeated fixtures: completed with `FAILED`, `NEEDS_DEVELOPER_REVIEW`, `NOT_ELIGIBLE`, and `NO_REPAIR_JOB` results; no false `VERIFIED` result.

Evidence: `testing/results/phases-11-15-rerun/REPORT.md` and `testing/results/phases-11-15-rerun/results.json` (the earlier `phases-11-15` output is retained as historical evidence).

## Limitations

- Multipass is not installed on the development Mac, so Phase 15 does not include an Ubuntu VM result.
- The successful vulnerable-dependency fixture is blocked when the Docker image has no offline npm cache for the fixture package.
- The supported repair scope remains exact npm dependency upgrades; source-code repairs and broad package-manager support are not enabled.
- Build checks are recorded as out of scope rather than falsely reported as passed.
