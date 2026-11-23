# Phase 0 baseline compatibility report

Date: 2026-11-23

## Existing CLI contract

The CLI command is `node kavach-cli.mjs scan <path-or-public-https-url>`.

Supported options include `--profile`, `--budget`, `--provider`, `--model`, `--model-base`, `--docker-tests`, `--docker-probes`, `--osv`, `--scope`, `--diff`, `--baseline`, `--postgres-cache`, `--save-baseline`, `--sarif`, `--confirmed-only`, `--phase-snapshots`, `--output-dir`, `--format`, `--fail-on`, and `--require-complete`.

Exit codes are `0` for no configured threshold, `1` when a threshold is reached, `2` for invalid input or runtime errors, and `3` when `--require-complete` is used and the review remains incomplete.

## Representative output

The quick scan of `testing/self-healing-fixtures/01-vulnerable-dependency` with an unavailable Ollama model returned exit code `0`. JSON included `id`, `source`, `coverage`, `summary`, `dependencies`, and finding metadata. The Markdown report stated that the run was incomplete because the local model returned HTTP 404. SARIF `2.1.0` was generated with an empty `results` array. No vulnerability or successful review was claimed.

## Database and user scoping

PostgreSQL stores scan runs, reports, repair jobs, attempts, notifications, and repair knowledge. Account-owned records carry the authenticated Firebase user identifier. API handlers require a verified Firebase session before accessing account data. Migrations are additive SQL files under `migrations/`; rollback requires a reviewed database backup and reverse migration rather than automatic record deletion.

## Provider and Docker behavior

The unavailable Ollama model test returned HTTP 404 and produced an honest incomplete report. The configured model timeout is bounded by `FIELDNOTE_LOCAL_MODEL_TIMEOUT_MS`. Docker checks use temporary workspaces, restricted environment variables, bounded output and timeouts, no Docker socket mount, and network disabled by default. Docker unavailability is reported as a limitation instead of a successful check.

## Conclusion

The feature flags, API configuration, baseline output contracts, provider failure behavior, database boundaries, and Docker restrictions are documented. No Kavach 2.0 advanced feature is enabled by default.
