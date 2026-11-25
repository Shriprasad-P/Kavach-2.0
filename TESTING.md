# Kavach 2.0 testing

## Current evidence

- Node suite: 117 tests passed, 0 failed.
- Python self-healing suite: 15 tests passed, 0 failed.
- AST benchmark: 10 local vulnerable/patched cases; TP 5, FP 0, FN 0, TN 5; precision 1.0, recall 1.0, F1 1.0.
- Source repair tests verify approval-gated isolated execution, failed-test reporting, and original-hash mismatch rejection.
- Mock-provider tests verify unavailable provider, timeout, malformed JSON, missing fields, oversized response, invalid risk, and provider-error handling.
- Live local-provider test used Ollama `qwen2.5:3b` with a harmless synthetic fixture; structured response, deterministic proposal validation, approval requirement, isolated verification, and original-source preservation all passed.
- Feature integration subprocess checks passed: flags disabled produced zero advanced findings/paths; AST plus attack-path flags produced one normalized finding and one path; Semgrep enabled returned `unavailable` without interrupting AST results.
- SARIF compatibility includes normalized advanced findings with `kavach/v1` fingerprints; Markdown includes advanced findings, attack paths and Semgrep state.

## Repair workflow

1. Kavach selects an existing validated finding.
2. The deterministic handler establishes eligibility and the verified target version or exact source replacement.
3. The proposal records finding ID, target paths, original hashes, diff or replacement, tests, assumptions, and risks.
4. An optional model may explain a dependency proposal only when `KAVACH_AI_FIX_AGENT=true`; it cannot select a version or execute a patch.
5. The developer must approve the recorded proposal.
6. The approved proposal is staged in a disposable workspace and original hashes are checked before any change.
7. Docker tests and a security rescan determine the final status.
8. A report is generated for success, failure, incomplete verification, or developer review.

Provider-unavailable, timeout, malformed-output, unsafe-path, and failed-verification cases remain non-success states. No result is marked verified without the mandatory checks.

Gemini CLI was not installed and Codex CLI was not invoked. No external provider test was performed.

## Phase 5 final host verification

- `npm run benchmark:deterministic` completed against 25 vulnerable/patched pairs; deterministic baseline: 82.4% precision, 56.0% recall, F1 0.667.
- `POSTGRES_PASSWORD=release-check docker compose config`, JavaScript syntax checks and `git diff --check` passed.
- `testing/run-self-healing-passes.mjs` completed three configured passes. The pinned Docker dependency repair returned `FAILED` with `ENOTCACHED`; the original fixture hashes remained unchanged.
- Multipass was not installed. Semgrep was not installed. The authenticated browser scan was started but remained in its model coverage phase at the last observation; browser repair approval and report export are not claimed.
- ADK bridge tests: 4 passed. Feature-flag tests including `KAVACH_ADK_BRIDGE`: 3 passed. These are mock-provider tests; no live `google.adk` runtime test was claimed because the package is not installed.
- ADK runtime smoke test: `google-adk==2.15.0` imported successfully in a temporary virtual environment. A real Gemini ADK request was attempted and failed with `ValueError: No API key was provided`; this is recorded as blocked by provider configuration.
- ADK dependency verification update: `.venv-adk/bin/pip install -r requirements-adk.txt` completed successfully and `.venv-adk/bin/python` imported `google.adk` version `2.15.0`. No live Gemini request is claimed because no credential is configured.
- ADK default-enable regression: unset ADK flags produce enabled backend flags; explicit false values still disable them. The New Review toggle is checked by default and an explicit local false preference remains respected. Cloud consent remains opt-in.
- Full regression after the diagnostic dashboard: 124 Node tests passed and 15 Python tests passed; syntax and `git diff --check` passed.
- Multipass attempt on 2026-11-24: host and daemon checks passed, but Ubuntu 24.04 ARM64 launch failed with a Canonical image hash mismatch. No VM tests executed and no instance remained after cleanup.
- A second Multipass attempt reproduced the image hash mismatch with a different actual digest and exit code `2`; no instance remained.
- Post-refresh Multipass attempt reproduced the mismatch with actual digest `ac0c7e17...ab9b`; daemon URL/hash evidence is preserved in `testing/results/multipass-image-blocker-20261124.md`.

### Multipass final verification — 2026-11-25

- Ubuntu 26.04.1 ARM64 VM, Node.js 22.14.0 and npm 10.9.2 were verified.
- Both source-repair tests that previously failed inside the VM passed after fixing disposable workspace permissions. The root cause was mode `0700` on the workspace root, which blocked Docker UID `65532` from reading `/repair/package.json`.
- The fix uses `0755` directories and `0644` staged files only inside the disposable workspace. Docker remains read-only, network-disabled, non-root, capability-dropped and resource-limited.
- Full Node suite: 124/124 passed. Python suite: 15/15 passed. Deterministic benchmark passed. Repeated self-healing passes exited 0. Evidence: `testing/results/multipass-20261125T080054Z/`.

## Multipass verification after manual daemon restart

- `multipass version`, QEMU driver check and `multipass find --force-update 24.04`: PASSED.
- Official Ubuntu 24.04 ARM64 image verification and launch: PASSED; verified digest is `50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e`.
- Guest architecture/resources/isolation: PASSED (`aarch64`, 2 CPUs, ~4 GiB RAM, ~20 GiB disk, no host mount).
- Actual `testing/multipass/run.sh`: FAILED honestly with 104 Node tests, 96 passed and 8 failed. The principal blocker is Ubuntu's Node.js 18 versus the project's Node.js >=22 requirement; Firebase/Jose compatibility errors were observed.
- VM cleanup: PASSED; no Multipass instances remained. The host repository remained unmounted and `git diff --check` passed.

### Multipass Node.js 22 correction

- The VM now installs official Node.js `v22.14.0` ARM64 with SHA256 manifest verification; host Node.js is not changed.
- Runtime: Node `v22.14.0`, npm `10.9.2`, architecture `arm64`, requirement satisfied.
- Python suite: 15 passed. Node suite: 124 total, 121 passed, 3 failed. Deterministic benchmark passed. Self-healing pass runner completed and preserved its non-success statuses.
- The three Node failures are in `tests/source-repair.test.mjs` and concern returned statuses (`NEEDS_DEVELOPER_REVIEW` versus expected `VERIFIED`/`FAILED`, and `incomplete` versus expected `unresolved`). They are not runtime failures.
- VM cleanup passed; no instances remained.

## Final Phase 5 release-readiness audit — 2026-11-25

- Host retest: Node 124/124, Python 15/15, deterministic benchmark and `git diff --check` passed.
- Latest Multipass evidence remains fully green for Ubuntu 26.04.1 ARM64, including Docker isolation and original-repository protection.
- Live Semgrep remains unverified because no executable is installed; adapter, normalization, unavailable handling and AST fallback tests passed.
- The approved Docker image is present with the expected ARM64 content ID, but dependency repair still requires an offline npm cache and reports `ENOTCACHED` honestly.
- Authenticated Brave reached New review, but starting the local review returned `Failed to fetch`; no browser repair or report export is claimed.
- Evidence: `testing/results/phase5-release-audit-20261125T083000Z/`.

## Final blocker-resolution attempt — 2026-11-25

- Semgrep live execution was not installed because no pinned project installation method exists; installing an arbitrary host package would not be reproducible. Adapter and unavailable fallback tests remain the verified coverage.
- The approved Docker image was inspected without changing it. Its npm cache contains zero entries, while the controlled dependency fixture requires `lodash@4.17.20`; offline repair therefore remains an honest `ENOTCACHED` blocker.
- Browser diagnosis found the first `Failed to fetch` was caused by no backend listener on port 4173. `npm start` restored `/api/health`, but the browser automation session became unavailable before the authenticated journey could be rerun.
- Evidence: `testing/results/phase5-blocker-resolution-20261125T084500Z/`.

## Authorized Phase 5 operations — 2026-11-25

- Semgrep installation was attempted in isolated Python environments. Python 3.15 is unsupported by the pinned wheel, and the Python 3.13 download stalled; live execution remains blocked.
- Exact `lodash@4.17.20` npm integrity was verified. The matching Docker-runtime cache also contains fixed target `4.17.21`. With the cache mounted read-only and copied to writable `/tmp`, network-disabled dependency installation and compatibility checks passed.
- The vulnerable fixture correctly remained `PARTIALLY_VERIFIED` because its rescan still found the original advisory. The intentional test-failure fixture correctly remained `FAILED`.
- Node 124/124, Python 15/15, integration 12/12, deterministic benchmark and `git diff --check` passed.
- Evidence: `testing/results/phase5-authorized-operations-20261125T090500Z/` and `testing/results/2026-11-25T08-54-12-148Z/`.
