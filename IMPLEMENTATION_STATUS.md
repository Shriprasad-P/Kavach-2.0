# Kavach 2.0 implementation status

Updated: 2026-11-23

## Phase 0 — Safety and compatibility foundation

Status: COMPLETED

Implemented:

- Central feature flags: `advancedDetection`, `attackPathExplorer`, and `aiFixAgent`.
- All three flags default to `false`.
- Local `GET /api/config` reports the active flags.
- Legacy scan behavior is unchanged while flags are disabled.
- Unit coverage for default, opt-in, and false-like values.
- Baseline CLI, SARIF, and Markdown evidence is recorded in `BASELINE_COMPATIBILITY_REPORT.md`.
- Provider-unavailable behavior, database boundaries, migration notes, and Docker restrictions are documented.
- Full regression suite passed: 116 Node tests and 15 self-healing Python tests.

## Later phases

| Phase | Status |
| --- | --- |
| 1. Hybrid advanced detection | IN_PROGRESS |
| 2. Normalized finding contract | COMPLETED |
| 3. Attack path explorer | COMPLETED |
| 4. AI fix agent | COMPLETED |
| 5. Integration and release | IN_PROGRESS |
| 6. Isolated patch verification | PARTIALLY_IMPLEMENTED |
| 7. Integration and release | IN_PROGRESS |
| 8. Google ADK | NOT_STARTED |

Phase 1 checkpoint:

- Implemented bounded Babel AST parsing for JavaScript and TypeScript.
- Implemented intraprocedural taint propagation and sanitizer boundaries.
- Implemented normalized `kavach-finding/v1` findings for SQL injection, XSS, command injection, SSRF, and path traversal sinks.
- Parse failures are returned as errors and do not interrupt legacy scanning.
- Added AST and normalization tests; the full Node suite passes with 106 tests.
- Added a bounded optional Semgrep adapter. It is not invoked unless advanced detection is explicitly enabled, and it reports unavailable, timeout, output-limit, and malformed-output states without weakening legacy results.
- Added a held-out local benchmark with five vulnerable/patched pairs across the supported categories. Measured result: TP 5, FP 0, FN 0, TN 5; precision 1.0, recall 1.0, F1 1.0.
- Integration update: Semgrep is connected through a disposable snapshot; advanced findings and attack paths are rendered in the existing report UI and exported additively to SARIF and Markdown.
- Live Semgrep execution remains unavailable because the binary is not installed.

Phase 2 checkpoint:

- Added collection validation for `kavach-finding/v1` records.
- Rejects unsafe source/sink paths, unsupported schemas, duplicate fingerprints, and invalid locations.
- Server validates opt-in advanced findings before returning or persisting scan results.
- Full Node suite passed: 108 tests, 0 failures.

Phase 3 checkpoint:

- Added bounded attack-path exploration from validated AST findings.
- Each path records source, sink, trace, evidence, scan ID, and explicit validation blockers.
- Paths are labeled observed static flow; no runtime reachability or exploitability is claimed.
- Unsafe locations are rejected and output is capped at 200 paths per scan.
- Full Node suite passed: 110 tests, 0 failures.

Phase 4 checkpoint:

- Existing repair proposal generation remains deterministic and approval-gated.
- The optional AI repair explainer is now controlled by `KAVACH_AI_FIX_AGENT` and is disabled by default.
- When disabled, proposals explicitly state that they use deterministic eligibility evidence.
- No AI-generated patch is executed automatically; approval and isolated verification remain mandatory.
- Proposal records now include finding ID, target paths, expected original hashes, unified diff where available, proposed tests, unresolved assumptions, and compatibility risks.
- The server validates proposals before approval, and the isolated executor rejects changed original hashes before patching.
- Full Node suite passes with 116 tests; Python self-healing suite passes with 15 tests.
- Phase 4 final verification completed with local Ollama `qwen2.5:3b` and a harmless synthetic fixture.
- Mock-provider tests cover unavailable provider, timeout, malformed JSON, missing fields, oversized responses, invalid risks, and provider errors.
- Live-provider evidence: structured explanation completed, deterministic proposal validation passed, approval was required, isolated Docker verification returned `VERIFIED`, and the original source remained unchanged.
- Gemini CLI was not installed and Codex CLI was not invoked; no external provider or secret was introduced.

Phase 6 checkpoint:

- Original file hashes are checked after staging and before patch application.
- Source and dependency repairs run only in disposable temporary workspaces.
- Mandatory test, rescan, original-finding, and repository-integrity checks are recorded as evidence.
- Unresolved or failed rescans cannot produce `VERIFIED`.
- Full Node suite passed: 113 tests, 0 failures; Python suite passed: 15 tests.
- The dependency-repair success path remains environment-blocked by the unavailable pinned Docker image/package cache.

Statuses are evidence-based and will only move to VERIFIED after tests support the acceptance criteria.
