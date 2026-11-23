# Kavach Repeated Self-Healing Test Report

Created: 2026-11-22T09:38:38.638Z

## Environment

- Multipass: unavailable (command not installed)
- Docker: available
- PostgreSQL: not required by the fixture runner
- Source repository: unchanged by the runner

## Pass results

| Fixture | Pass | Status | Evidence |
|---|---:|---|---|
| 01-vulnerable-dependency | 1 | FAILED | npm error code ENOTCACHED npm error request to https://registry.npmjs.org/lodash failed: cache mode is 'only-if-cached' but no cached response is available. npm error Log files were not written due to an error writing to the directory: /.npm/_logs npm error You can rerun the command with `--loglevel=verbose` to see the logs in your terminal |
| 01-vulnerable-dependency | 2 | NEEDS_DEVELOPER_REVIEW | The same patch was proposed again; duplicate application was blocked. |
| 02-no-fixed-version | 1 | NOT_ELIGIBLE | recorded |
| 03-incompatible-constraint | 1 | NOT_ELIGIBLE | recorded |
| 04-tests-fail | 1 | FAILED | npm error code ENOTCACHED npm error request to https://registry.npmjs.org/lodash failed: cache mode is 'only-if-cached' but no cached response is available. npm error Log files were not written due to an error writing to the directory: /.npm/_logs npm error You can rerun the command with `--loglevel=verbose` to see the logs in your terminal |
| 04-tests-fail | 2 | NEEDS_DEVELOPER_REVIEW | The same patch was proposed again; duplicate application was blocked. |
| 05-already-fixed | 1 | NO_REPAIR_JOB | The fixture has no targeted finding; no repair job was created. |

## Status counts

- FAILED: 2
- NEEDS_DEVELOPER_REVIEW: 2
- NOT_ELIGIBLE: 2
- NO_REPAIR_JOB: 1

## Failure probes

| Probe | Status | Evidence |
|---|---|---|
| patch-generation-failure | CAPTURED | Python self-healing engine exited with code 1. |
| docker-failure | CAPTURED | docker: Error response from daemon: No such image: kavach-image-that-does-not-exist:latest  Run 'docker run --help' for more information  |
| test-failure | CAPTURED | docker exit code 17 |
| rescan-failure | CAPTURED | The project folder does not exist or cannot be opened. |
| report-generation-failure | CAPTURED | Python self-healing engine exited with code 1. |
| database-connection-failure | CAPTURED | {"state":"offline","message":"connect ECONNREFUSED 127.0.0.1:1"}  |
| dependency-installation-failure | SEE_FIXTURE_RESULT | The vulnerable and intentional-test-failure fixtures record the real offline npm failure. |

## Integrity and limitations

- Git branch: main
- Git HEAD unchanged: true
- Pre-existing Git status unchanged (excluding generated testing/results files): true
- Each approved repair was staged in a temporary workspace and never written to the fixture directory.
- Per-pass fixture digests are recorded in results.json; all fixture source snapshots remained unchanged in this run.
- The intentional test-failure fixture was blocked earlier by offline dependency installation; the separate Docker test-failure probe reached the non-zero test exit.
- Temporary repair workspaces are deleted by the sandbox finally-block.
- A `VERIFIED` result requires Docker checks and a completed OSV rescan; blocked infrastructure is not converted into success.
- This run uses Docker because Multipass is not installed on the host; it is not a Multipass VM result.
