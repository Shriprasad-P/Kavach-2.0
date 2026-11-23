# Kavach 2.0 project status

Current checkpoint: Phase 1 — Hybrid advanced detection, `IN_PROGRESS`.

Last verified checkpoint: `5aee956` completed Phase 0.

Current safe continuation:

1. Add and test the optional Semgrep adapter with bounded subprocess execution.
2. Build the fixed vulnerable/patched detection benchmark and record measured precision, recall, F1, and false positives.
3. Review the normalized finding contract and add server-side snapshot/path validation.
4. Only then mark Phase 1 complete and begin the Attack Path Explorer.

New features remain disabled by default.
