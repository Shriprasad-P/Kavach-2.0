# Kavach 2.0 project status

Current checkpoint: Phase 4 — AI fix agent, `IN_PROGRESS`.

Last verified checkpoint: `5aee956` completed Phase 0.

Current safe continuation:

1. Connect the tested optional Semgrep adapter to the opt-in advanced scan path.
2. Add deliberate UI presentation for advanced findings without changing the legacy view when disabled.
3. Complete the AI fix agent's structured proposal/review contract and tests without enabling automatic execution.

Phase 1 evidence so far:

- Node suite: 110 passed, 0 failed.
- Self-healing Python suite: 15 passed, 0 failed at the Phase 0 baseline.
- Held-out AST benchmark: 10 cases, TP 5, FP 0, FN 0, TN 5; precision 1.0, recall 1.0, F1 1.0.
- Semgrep live execution: not claimed; the adapter is tested, but Semgrep is not installed/configured in this environment.

New features remain disabled by default.
