# Kavach 2.0 implementation log

## 2026-11-23

### Phase 0 completed

- Added central opt-in feature flags and `/api/config`.
- Captured CLI, SARIF, Markdown, provider failure, database, and Docker baseline evidence.
- Tests: 99 Node tests and 15 Python self-healing tests passed.
- Checkpoints: `4f6457c`, `5aee956`.

### Phase 1 in progress

- Added `advanced-detection.mjs` with bounded Babel AST parsing and intraprocedural taint tracking.
- Added `normalized-finding.mjs` with schema version `kavach-finding/v1`.
- Wired advanced findings into scan results only when `KAVACH_ADVANCED_DETECTION=true`.
- Added AST tests. Current full Node suite: 103 passed, 0 failed.
- Remaining work is documented in `IMPLEMENTATION_STATUS.md`.
