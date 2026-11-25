# Authorized Phase 5 operations

Date: 2026-11-25

## Semgrep

- Attempted isolated install with `python3 -m venv .venv-semgrep` and `semgrep==1.187.0`.
- Host `python3` is Python 3.15, outside the Semgrep 1.187.0 ARM64 wheel range; the attempt was cancelled before installation completed.
- Retried with available Python 3.13 in `.venv-semgrep-313`. The official ARM64 wheel download stalled at low throughput and was cancelled before completion.
- No system Python or host package was modified. No live Semgrep scan is claimed.
- Existing Semgrep normalization, optional-flag and unavailable fallback tests remain passing.

Result: BLOCKED by the external package download/runtime environment.

## Offline dependency repair

- `lodash@4.17.20` was obtained from the official npm registry and its SHA-512 exactly matched npm metadata:
  `sha512-PlhdFcillOINfeV7Ni6oF1TAEayyZBoZ8bcshTHqOYJYlrqzRK5hagpagky5o4HfCzzd1TRkXPMFq6cKk9rGmA==`.
- The fixed target `lodash@4.17.21` was also added because the repair target must be available for isolated `npm ci`.
- The cache was generated with the Docker image's npm 10.9 runtime, mounted read-only, copied into the container's writable temporary cache, and used with `--network=none`.
- The approved image remained `sha256:0e1754758c2df4cfa3e68d59e2e1b7374bb7fd9ea6328eaaacf15cc934af8202`.
- Dependency repair run: `testing/results/2026-11-25T08-54-12-148Z/`.
- Lockfile consistency, dependency installation, compatibility and project-test checks passed for the eligible fixture. The vulnerable finding remained `PARTIALLY_VERIFIED` because the rescan still matched the original advisory. The intentional test-failure fixture correctly returned `FAILED`.
- Original fixture files remained unchanged and temporary repair workspaces were removed.

Result: VERIFIED for offline dependency execution and safety behavior; the fixture repair itself is not `VERIFIED` because the rescan remains unresolved.

## Browser

- Backend startup and health were verified earlier with `npm start` and `/api/health`.
- No authenticated browser journey was completed in this run because the browser automation session was unavailable. No authentication bypass, approval, repair or export is claimed.

Result: BLOCKED.

## Regression

- Node: 124/124 passed.
- Python: 15/15 passed.
- ADK/configuration/feature/Semgrep adapter tests: 12/12 passed.
- Deterministic benchmark: passed.
- `git diff --check`: passed.
