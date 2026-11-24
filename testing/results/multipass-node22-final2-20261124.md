# Multipass Node.js 22 final verification — 2026-11-24

## Runtime

- Ubuntu 24.04 ARM64 VM: booted successfully.
- Node.js: `v22.14.0` ARM64 tarball from `nodejs.org`; SHA256 checked against the official `SHASUMS256.txt` manifest.
- npm: `10.9.2`.
- `process.arch`: `arm64`.
- Kavach requirement: `node >=22` — satisfied.

## Executed checks

- Python self-healing suite: **PASSED**, 15 tests.
- Node.js suite: **FAILED**, 124 tests; 121 passed and 3 failed.
- Deterministic benchmark: **PASSED**, 25 vulnerable/patched pairs; baseline 82.4% precision, 56.0% recall, F1 0.667.
- Repeated self-healing runner: **COMPLETED** with statuses `NEEDS_DEVELOPER_REVIEW`, `NOT_ELIGIBLE`, `NOT_ELIGIBLE`, `NEEDS_DEVELOPER_REVIEW`, `NO_REPAIR_JOB`.

## Remaining application failures

All three failures are in `tests/source-repair.test.mjs` and reproduce under the required Node.js 22 runtime:

1. `source repair executes only in the isolated Docker workspace`: expected `VERIFIED`, actual `NEEDS_DEVELOPER_REVIEW`.
2. `source repair does not claim success when isolated tests fail`: expected `FAILED`, actual `NEEDS_DEVELOPER_REVIEW`.
3. `source repair does not verify when the security rescan is unresolved`: expected `unresolved`, actual `incomplete`.

These are application behavior/test expectation mismatches, not Node.js 18 compatibility failures. No application logic was changed during this verification.

## Safety and cleanup

- Project transferred as an archive; no host filesystem mount was used.
- VM used 2 CPUs, 4 GiB memory and 20 GiB disk.
- VM was deleted by the harness after the run.
- Final `multipass list`: `No instances found`.
- Host source repository remained unchanged apart from the harness and documentation/evidence changes in this checkpoint.

The Multipass environment and runtime verification are **PASSED**. The complete Kavach application suite is **FAILED** until the three source-repair behavior mismatches are resolved and rerun.
