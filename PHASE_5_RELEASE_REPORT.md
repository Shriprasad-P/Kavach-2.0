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
