# Kavach 2.0 Phase 5 release report

Date: 2026-11-23

## Verified in this checkpoint

- `npm test`: 117 passed, 0 failed.
- `npm run test:self-healing`: 15 passed, 0 failed.
- `npm run benchmark:deterministic`: completed with the existing 25-pair corpus and recorded the actual baseline metrics.
- `POSTGRES_PASSWORD=release-check docker compose config`: passed.
- CLI help and exit-code documentation: verified.
- Repeated self-healing fixture runner: completed three configured passes with actual `FAILED`, `NEEDS_DEVELOPER_REVIEW`, `NOT_ELIGIBLE`, and `NO_REPAIR_JOB` results.
- Generated pass evidence: `testing/results/2026-11-23T10-29-59-715Z/`.
- Source repository integrity remained unchanged during the repeated fixture run.
- Feature integration subprocess checks passed with all flags disabled and with AST/attack-path flags enabled.
- Semgrep-enabled scan returned `unavailable` without interrupting AST detection because Semgrep is not installed.
- Advanced findings and attack paths are included additively in the existing report UI, Markdown report and SARIF export.
- Docker repair verification was executed with the existing `node:22-alpine` image (`sha256:0e1754758c2df4cfa3e68d59e2e1b7374bb7fd9ea6328eaaacf15cc934af8202`). The container used network `none`, a read-only root filesystem, dropped capabilities, no-new-privileges, 768 MB memory, 1 CPU and 96 PIDs. The repair was isolated, but failed honestly at offline lockfile validation with `ENOTCACHED`; no success was claimed and source hashes were unchanged.

## Compatibility

- Legacy CLI, SARIF, Markdown, dependency scanning, Docker sandbox and report paths remain in place.
- Feature flags remain disabled by default.
- PostgreSQL remains optional for headless CLI scans and is used for authenticated history when configured.
- Compose uses loopback-only PostgreSQL exposure, a persistent volume, a health check, read-only root filesystem and restricted temporary filesystems.

## Release blockers and limitations

- Multipass is not installed on this Mac; no Ubuntu VM result is claimed.
- Phase 4 live local Ollama verification is complete; Codex and Gemini provider execution remains unverified.
- The model-backed benchmark requires a configured provider; the deterministic benchmark is the reproducible local fallback.
- A signed-in browser journey was started against the configured public fixture repository. The authenticated UI showed the scan progressing through the model coverage hunt (10/128 calls at the last observation), but it had not completed during this verification window; no browser repair or export success is claimed.
- Docker-dependent repair success requires the pinned Kavach image and its offline package cache; the repeated fixture run correctly reported missing cache/image failures instead of success.
- Phase 6 verification checks now reject changed snapshots and preserve unresolved rescan status as non-success.

Phase 5 remains `IN_PROGRESS` until the environment-dependent Multipass, authenticated browser, and Docker-cache checks are available.

## Multipass verification attempt — 2026-11-24

- Host: Apple Silicon `arm64`, macOS `27.2.1`, 24 GB RAM, approximately 18 GB free disk at inspection.
- Multipass: `1.17.2+mac`, daemon responded, active driver `qemu`, no pre-existing instances.
- Script: `testing/multipass/run.sh` passed `bash -n`; executable mode was corrected to `755`. Defaults now use `kavach-security-test`, 2 CPUs, 4 GB RAM and 20 GB disk, and newly created VMs are removed after the run unless `KAVACH_MULTIPASS_RETAIN=true`.
- Launch command was attempted with Ubuntu 24.04. VM creation was blocked during image verification: the ARM64 image hash did not match the expected Canonical hash (`expected 50e24e1f...c50348e`, `got fb69d3c0...fa3b`).
- Result: VM-specific tests were not executed. Cleanup verified `multipass list` returned `No instances found.` No unrelated VM was touched and no original repository files were mounted.
- A second execution on the same host also failed before boot with the same expected hash but a new actual hash (`df43c601...2e52`), confirming the image integrity problem is repeatable. Script exit code was `2`; `multipass list` again returned `No instances found.`
- After `multipass find --force-update 24.04` returned exit `0`, one controlled retry still failed with actual hash `ac0c7e17...ab9b` against expected `50e24e1f...c50348e`, exit `2`. Daemon logs show the exact Canonical URL and repeated `OperationCanceledError`/cache fallback. Evidence: `testing/results/multipass-image-blocker-20261124.md`.
- Ubuntu 22.04 LTS metadata was inspected only as an alternative; it was not launched and does not change the required 24.04 baseline.
- Checksum/network evidence is preserved in `testing/results/multipass-network-diagnostics-20261124.md`. Canonical's checksum matches Multipass's expected hash; three actual download hashes differ. The daemon logs show cancellation and cache fallback. Privileged cache recovery was not executed pending explicit authorization.
- Authorization was provided, but the runner could not execute `sudo launchctl` because macOS required an interactive password. The exact network-cache directory was absent, so no deletion was attempted. Post-recovery refresh and launch remain NOT EXECUTED.

## Multipass verification after manual daemon restart — 2026-11-24

- Daemon check: PASSED. `multipass version` returned `1.17.2+mac`; driver remained `qemu`; no driver change was made.
- Metadata refresh: PASSED. `multipass find --force-update 24.04` returned exit code `0` and exposed Ubuntu 24.04 LTS ARM64 release `20261017`.
- Image integrity: PASSED. Multipass completed image verification with image hash prefix `50e24e1fb79e`, matching Canonical's recorded SHA-256 `50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e`.
- VM launch and boot: PASSED. `kavach-security-test` booted Ubuntu 24.04.5 LTS ARM64 (`aarch64`) with 2 CPUs, approximately 4 GiB RAM and a 20 GiB disk allocation. `Mounts: --` and the guest check found no host project path before archive transfer.
- Actual Kavach Multipass suite: FAILED. After fixing the harness archive manifest, the real VM run executed 104 Node tests: 96 passed and 8 failed. The failures include Node.js 18 supplied by Ubuntu 24.04 versus the project's declared Node.js `>=22`, producing Firebase/Jose `ERR_REQUIRE_ESM` failures, plus related repair-status assertions. This is not a passing application verification.
- Harness correction: `testing/multipass/run.sh` now transfers all root `.mjs` modules, `benchmarks`, `vendor`, and disables macOS resource-fork entries. The first run also exposed and recorded the prior incomplete archive manifest.
- Cleanup and integrity: PASSED. The script removed the VM after the final run; `multipass list` returned `No instances found`. Host `git diff --check` passed and the original repository was not mounted or modified by the VM run.

The VM, image, resource, isolation and cleanup checks are verified. The full in-VM Kavach suite remains FAILED until the VM test environment provides the project's required Node.js 22+ runtime and the resulting suite is rerun.

## Multipass runtime correction — 2026-11-24

- The VM harness now installs the pinned official Node.js `v22.14.0` ARM64 tarball and verifies it against Node.js's official `SHASUMS256.txt`. The host Node.js installation is untouched.
- Runtime evidence: Node `v22.14.0`, npm `10.9.2`, `process.arch=arm64`, and the `>=22` requirement satisfied.
- Python self-healing tests: 15 passed. Deterministic benchmark: passed. Repeated self-healing runner completed with recorded non-success statuses where infrastructure or eligibility prevented repair.
- Node suite: 124 tests executed, 121 passed and 3 failed. The failures are application-level source-repair expectation mismatches: two expected `VERIFIED`/`FAILED` statuses returned `NEEDS_DEVELOPER_REVIEW`, and one expected `unresolved` returned `incomplete`.
- VM cleanup and host repository protection passed. Detailed evidence: `testing/results/multipass-node22-final2-20261124.md` and the archived logs in `testing/results/multipass-node22-final2-20261124/multipass-evidence.tar.gz`.

Multipass infrastructure verification is PASSED, but Phase 5 remains `IN_PROGRESS`; the complete Kavach suite is not release-clean because three application tests fail under the correct runtime.

## Multipass Docker image verification — 2026-11-24

- The previous three failures were first confirmed as a missing local `node:22-alpine` image, not a VM boot, Docker daemon or ARM64 mismatch.
- The host contained the previously approved image with content ID `sha256:0e1754758c2df4cfa3e68d59e2e1b7374bb7fd9ea6328eaaacf15cc934af8202`. The current registry tag resolved to a different digest (`sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a`), so it was not substituted.
- `testing/multipass/run.sh` now transfers the approved local image archive, loads it in the VM, verifies the exact content ID, and runs Node tests through the VM Docker group. No automatic image pull or security relaxation was added.
- Docker daemon: PASSED. Docker architecture: `arm64`. Approved image load and digest verification: PASSED.
- Full VM Node suite: 124 executed, 122 passed, 2 failed. Test 57 now passes. Tests 55 (`source repair executes only in the isolated Docker workspace`) and 59 (`source repair does not verify when the security rescan is unresolved`) still fail because the isolated source-test container returns a failed test result before the expected verification branch.
- Python self-healing tests: 15/15 passed. Deterministic benchmark: passed. Repeated passes: executed with recorded non-success statuses; no false success was reported.
- VM cleanup: PASSED; `multipass list` returned `No instances found.` Host source integrity remained unchanged apart from generated evidence and the harness edit.
- Result: Docker image availability is resolved, but complete Multipass verification remains `IN_PROGRESS` pending investigation of the two remaining source-repair test failures. Evidence is preserved under `testing/results/multipass-20261124T173446Z/`.
- Follow-up investigation: the two tests pass independently on the host (`6/6` source-repair tests), but fail inside the guest's nested Docker execution even after explicitly setting writable npm cache/log paths inside the isolated container. The VM result remains `122/124` with the same two failures; no application verification state was relaxed and unresolved rescans still cannot become `VERIFIED`. Latest evidence: `testing/results/multipass-20261124T174145Z/`.
- The Multipass baseline is now configured for Ubuntu 26.04 LTS ARM64, matching the existing `changeable-passerine` VM. Historical Ubuntu 24.04 results remain preserved as historical evidence; future harness-created VMs use `multipass launch 26.04`.
- Final source-repair verification on 2026-11-25 found the root cause: the disposable workspace root was mode `0700`, preventing Docker UID `65532` from traversing `/repair` and causing npm `EACCES` on `/repair/package.json`. The fix grants only `0755` traverse permissions to the disposable workspace directories and `0644` read permissions to staged files. Container isolation is unchanged.
- Both formerly failing source-repair tests passed inside Multipass. Full Node suite: 124/124 passed. Python suite: 15/15 passed. Deterministic benchmark: passed. Repeated passes: exit code 0. Runtime: Ubuntu 26.04.1 ARM64, Node 22.14.0, npm 10.9.2. Evidence: `testing/results/multipass-20261125T080054Z/`. Final configured Multipass result: PASSED.

## Final release-readiness audit — 2026-11-25

Evidence: `testing/results/phase5-release-audit-20261125T083000Z/`.

| Requirement | Status | Evidence |
|---|---|---|
| Legacy Node regression suite | VERIFIED | `npm test`: 124/124 passed |
| Python self-healing suite | VERIFIED | `npm run test:self-healing`: 15/15 passed |
| Deterministic benchmark | VERIFIED | completed successfully |
| Multipass VM, isolation and cleanup | VERIFIED | latest Multipass evidence |
| Docker source-repair isolation | VERIFIED | latest Multipass source-repair tests |
| Feature flags disabled by default | VERIFIED | feature-flag tests and configuration |
| SARIF/Markdown compatibility | VERIFIED | CLI and scan export tests |
| Live Semgrep execution | BLOCKED | executable not installed; adapter fallback tested |
| Dependency-repair success | BLOCKED | approved image present, offline npm cache unavailable; `ENOTCACHED` remains an honest failure |
| Authenticated browser scan-to-report journey | BLOCKED | local New review returned `Failed to fetch` |
| Cloud-provider repair approval/export | NOT ATTEMPTED | no external provider or source transmission used |

Phase 5 remains `IN_PROGRESS`. The evidence supports a verified local/VM test result, not a production-readiness claim, because live Semgrep, dependency repair success and the browser journey remain unverified.

## Final blocker-resolution attempt — 2026-11-25

Evidence: `testing/results/phase5-blocker-resolution-20261125T084500Z/`.

- Semgrep remains `BLOCKED`: the executable is absent and the repository does not pin a supported installation source. No arbitrary host package was installed.
- Dependency repair remains `BLOCKED`: the approved ARM64 image is intact, but its npm cache has zero entries and the controlled fixture requires `lodash@4.17.20`. Network remained disabled.
- Browser workflow remains `BLOCKED`: the first failure was a stopped backend (`/api/health` and `/api/auth/me` could not connect). Starting `npm start` made the backend healthy, but the browser automation session became unavailable before an authenticated scan completed.
- Regression baseline remains verified: Node 124/124, Python 15/15, deterministic benchmark completed, and `git diff --check` passed.

Phase 5 remains `IN_PROGRESS`; no blocker was converted into a false pass.

## Authorized operations — 2026-11-25

Evidence: `testing/results/phase5-authorized-operations-20261125T090500Z/`.

- Semgrep live verification is `BLOCKED`: Python 3.15 is unsupported by the pinned ARM64 wheel, Python 3.13 is available, but the 53.7 MB official wheel download stalled before completion. Adapter and unavailable-path tests passed.
- Offline dependency execution is `VERIFIED`: exact npm integrity for lodash 4.17.20 matched, the fixed target 4.17.21 was cached with the Docker runtime, and the cache was used read-only with network disabled. The eligible fixture remained `PARTIALLY_VERIFIED` because its rescan still matched the original advisory; no false success was reported.
- Browser E2E remains `BLOCKED` because the authenticated browser automation session was unavailable. No approval or report export is claimed.
- Fresh regression: Node 124/124, Python 15/15, integration 12/12, deterministic benchmark and diff check passed.
