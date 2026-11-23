# Test results

## Phase 0 checkpoint

- Feature-flag unit tests: added; verify with `npm test`.
- JavaScript syntax checks: `node --check public/app.js` and `node --check server.mjs`.
- Formatting check: `git diff --check`.
- `npm test`: 99 passed, 0 failed.
- `npm run test:self-healing`: 15 passed, 0 failed.
- `GET /api/config`: all three feature flags returned `false` by default.
- Baseline CLI, SARIF, and Markdown evidence: documented in `BASELINE_COMPATIBILITY_REPORT.md`.
- Provider unavailable behavior: Ollama HTTP 404 recorded as an incomplete run without a false success.

No advanced detection, attack-path, or AI-fix capability is marked verified by this checkpoint.
