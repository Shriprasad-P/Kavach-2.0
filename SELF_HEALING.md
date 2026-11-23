# Kavach Self-Healing Engine

Kavach contains an intentionally narrow self-healing workflow for confirmed OSV-backed npm dependency findings and a separately gated JavaScript/TypeScript command-injection source handler.

## Workflow

```text
OSV finding
  → eligibility check
  → verified fixed-version proposal
  → optional existing Kavach model explanation
  → developer approval
  → disposable repair workspace
  → Docker verification of the applicable dependency or source checks
  → Kavach OSV rescan
  → Markdown repair report
```

The original repository is never used as the repair workspace. Browser folder repairs require the source snapshot to still be available in the current page. A saved report opened after a reload can still produce a proposal, but approval will require the source snapshot again.

## Supported repair scope

The first handler supports only:

- npm dependencies
- exact installed versions
- exact `package.json` dependency declarations
- `package.json` plus a supported npm lockfile
- confirmed findings with OSV fixed-version evidence

The engine rejects source-pattern leads, unsupported ecosystems, version ranges, missing lockfiles, missing fixed versions, malformed proposals, and findings that were not confirmed.

Python/Java and other source categories, automatic merge, private Git checkout repair, and broad package-manager support are not enabled yet. The only source-code handler currently enabled is the exact JavaScript/TypeScript command-injection handler documented in `ADVANCED_SELF_HEALING_PHASES_16_20.md`.

## Components

- `self_healing/engine.py`: dependency-free Python eligibility, proposal validation, and report generation.
- `self-healing.mjs`: Node bridge and stable finding mapping.
- `repair-sandbox.mjs`: temporary-workspace patching and bounded Docker verification.
- `migrations/001_self_healing.sql`: additive PostgreSQL job and attempt tables.
- `database.mjs`: repair history persistence.
- `server.mjs`: authenticated repair API routes and rescan orchestration.
- `public/app.js`: repair proposal and approval controls inside existing finding cards.
- `migrations/002_repair_hardening.sql`: risk, approval, verification-evidence, and local notification storage.

## API

All routes require the existing verified Firebase session and localhost same-origin protections.

```text
POST /api/runs/:runId/repair
GET  /api/repair-jobs
GET  /api/repair-jobs/:jobId
POST /api/repair-jobs/:jobId/approve
POST /api/repair-jobs/:jobId/reject
GET  /api/repair-notifications
GET  /api/repair-metrics
GET  /api/dashboard
```

Approval is an explicit user action. Approval never merges or commits a change to the original repository.

Every proposal has a risk class and a maximum attempt count. Blocked proposals cannot execute. Recent repair history is shown as advisory context only; it never replaces current eligibility or verification. Local notifications record approval-required, started, successful, failed, and developer-review events.

## Running tests

```sh
python3 -m unittest discover -s self_healing -p 'test_*.py'
npm test
```

Docker and PostgreSQL must be running for a live dashboard repair. When Docker is offline, the repair is recorded as `NEEDS_DEVELOPER_REVIEW`; it is not reported as successful.

## Status meanings

- `VERIFIED`: Docker checks and the post-repair OSV rescan passed.
- `FAILED`: isolated execution or verification failed.
- `PARTIALLY_VERIFIED`: some evidence exists, but the required proof is incomplete.
- `NEEDS_DEVELOPER_REVIEW`: execution was blocked or the evidence is incomplete.
- `NOT_ELIGIBLE`: the finding is outside the supported safe repair scope.
