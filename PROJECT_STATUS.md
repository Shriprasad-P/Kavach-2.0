# Kavach 2.0 project status

Current checkpoint: Phase 4 — AI fix agent, `IN_PROGRESS`.

Last verified checkpoint: `5aee956` completed Phase 0.

Current safe continuation:

1. Connect the tested optional Semgrep adapter to the opt-in advanced scan path.
2. Add deliberate UI presentation for advanced findings without changing the legacy view when disabled.
3. Complete the AI fix agent's structured proposal/review contract and tests without enabling automatic execution.

Phase 1 evidence so far:

- Node suite: 112 passed, 0 failed.
- Self-healing Python suite: 15 passed, 0 failed at the Phase 0 baseline.
- Held-out AST benchmark: 10 cases, TP 5, FP 0, FN 0, TN 5; precision 1.0, recall 1.0, F1 1.0.
- Semgrep live execution: not claimed; the adapter is tested, but Semgrep is not installed/configured in this environment.

Phase 4 evidence:

- Structured repair proposal metadata and deterministic validation are implemented.
- Original file hashes are checked in the isolated workspace before patching.
- Rejection, failed-test, and changed-snapshot cases are covered by tests.
- Phase 4 is not complete: no AI provider is configured for live enabled/provider-timeout/malformed-response verification.
- Phase 5 will begin only after that provider-level evidence is available.

Phase 5 evidence:

- Release checks and compatibility documentation are implemented in `PHASE_5_RELEASE_REPORT.md`.
- Docker Compose config, deterministic benchmark, CLI compatibility, regression suites, and repeated-pass evidence were verified.
- Phase 5 remains IN_PROGRESS because Multipass, a configured AI provider, an authenticated browser journey, and a fully cached Docker repair environment are unavailable in this host environment.

Phase 6 evidence:

- Isolated source verification now rejects changed snapshots and records mandatory evidence.
- Failed or unresolved rescans remain non-success states.
- Full test result: 113 Node tests and 15 Python tests passed.
- Dependency-repair success is still blocked by the unavailable pinned Docker image/package cache.

New features remain disabled by default.
