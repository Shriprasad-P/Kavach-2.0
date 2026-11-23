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
- Added AST tests. Current full Node suite: 106 passed, 0 failed.
- Added a bounded optional Semgrep adapter and path-normalization tests. Semgrep stderr is kept separate from JSON output; unavailable, timeout, output-limit, and malformed-output states are explicit.
- Added a held-out benchmark covering five vulnerable/patched pairs. Actual measured result: TP 5, FP 0, FN 0, TN 5; precision 1.0, recall 1.0, F1 1.0.
- Semgrep is not installed/configured in this environment, so no live Semgrep scan result is claimed.
- Remaining work is documented in `IMPLEMENTATION_STATUS.md`.

### Phase 2 completed

- Added normalized finding collection validation and server-side enforcement.
- Unsafe paths, unsupported schemas, duplicate fingerprints, and invalid locations are rejected with explicit diagnostics.
- Tests: 108 Node tests passed, 0 failed.

### Phase 3 completed

- Added the opt-in attack-path explorer from normalized advanced findings.
- Added bounded output, unsafe-location rejection, trace/evidence retention, and non-confirming status labels.
- Tests: 110 Node tests passed, 0 failed.

### Phase 4 in progress

- Gated the optional AI repair explainer behind `KAVACH_AI_FIX_AGENT=false` by default.
- Deterministic repair proposals, approval enforcement, isolated execution, and verification remain the only execution path.
- Live AI model execution was not claimed at the earlier checkpoint; final verification is recorded below.
- Added structured proposal review evidence, deterministic proposal validation, and original-hash checks before isolated patching.
- Full evidence run: 112 Node tests passed and 15 Python tests passed.
- Earlier blocker: no configured AI provider was available at the initial Phase 4 checkpoint.

### Phase 4 completed

- Added bounded mock-provider handling for unavailable, timeout, malformed JSON, missing fields, oversized output, invalid risks, and provider errors.
- Verified a live local Ollama workflow with `qwen2.5:3b` and a harmless synthetic fixture.
- Live result: structured explanation completed, deterministic proposal validation passed, approval required, isolated Docker verification `VERIFIED`, original source unchanged.
- Full suites: 116 Node tests passed and 15 Python tests passed.
- Phase 5 was not advanced.

### Phase 5 in progress

- Added deterministic release commands: `npm run benchmark:deterministic` and `npm run test:all`.
- Verified Docker Compose syntax and CLI compatibility.
- Ran the repeated fixture workflow and preserved its actual report/evidence under `testing/results/2026-11-23T09-48-49-226Z/`.
- Multipass is unavailable on this host; no VM result is claimed.

### Phase 6 verification hardening

- Added original-hash enforcement before source and dependency patch application.
- Added source verification evidence for mandatory checks and explicit unresolved-rescan coverage.
- Tests: 113 Node tests passed, 0 failed; 15 Python tests passed.
- Full dependency repair success remains unverified because the pinned Docker image/package cache is unavailable.
