# Kavach Repeated Self-Healing Test Report

Created: 2026-11-22T09:30:16.228Z

## Environment

- Multipass: unavailable (command not installed)
- Docker: available
- PostgreSQL: not required by the fixture runner
- Source repository: unchanged by the runner

## Pass results

| Fixture | Pass | Status | Evidence |
|---|---:|---|---|
| 01-vulnerable-dependency | 1 | FAILED | npm error code ENOTCACHED npm error request to https://registry.npmjs.org/lodash failed: cache mode is 'only-if-cached' but no cached response is available. npm error Log files were not written due to an error writing to the directory: /.npm/_logs npm error You can rerun the command with `--loglevel=verbose` to see the logs in your terminal |
| 02-no-fixed-version | 1 | NOT_ELIGIBLE | recorded |
| 03-incompatible-constraint | 1 | NOT_ELIGIBLE | recorded |
| 04-tests-fail | 1 | FAILED | npm error code ENOTCACHED npm error request to https://registry.npmjs.org/lodash failed: cache mode is 'only-if-cached' but no cached response is available. npm error Log files were not written due to an error writing to the directory: /.npm/_logs npm error You can rerun the command with `--loglevel=verbose` to see the logs in your terminal |
| 05-already-fixed | 1 | NO_REPAIR_JOB | The fixture has no targeted finding; no repair job was created. |

## Status counts

- FAILED: 2
- NOT_ELIGIBLE: 2
- NO_REPAIR_JOB: 1

## Integrity and limitations

- Each approved repair was staged in a temporary workspace and never written to the fixture directory.
- Temporary repair workspaces are deleted by the sandbox finally-block.
- A `VERIFIED` result requires Docker checks and a completed OSV rescan; blocked infrastructure is not converted into success.
- This run uses Docker because Multipass is not installed on the host; it is not a Multipass VM result.
