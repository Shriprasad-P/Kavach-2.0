# Phase 5 blocker-resolution evidence

Date: 2026-11-25

## Semgrep

- `command -v semgrep`: unavailable.
- The adapter invokes an executable named `semgrep`; the repository does not pin a Semgrep package or provide a supported lockfile installation method.
- Existing adapter, normalization, optional-flag and unavailable/fallback tests passed previously and remain the verified path.
- No arbitrary host installation was performed.

Result: BLOCKED for live execution; optional failure handling remains verified.

## Docker dependency repair

- Approved image: `node:22-alpine`.
- Verified ARM64 content ID: `sha256:0e1754758c2df4cfa3e68d59e2e1b7374bb7fd9ea6328eaaacf15cc934af8202`.
- In-container `npm cache ls` returned zero entries.
- Controlled fixture requires `lodash@4.17.20` and proposes `4.17.21`.
- The repair uses `npm install --package-lock-only --offline` and `npm ci --offline` inside a network-disabled, non-root, read-only Docker workspace.

Result: BLOCKED by the empty approved-image cache. The required package cannot be restored without an approved offline cache/archive; no network was enabled and no image was replaced.

## Browser workflow

- Initial `Failed to fetch` occurred while no backend process was listening on port 4173; direct `/api/health` and `/api/auth/me` requests failed at TCP connection.
- Starting the existing `npm start` entrypoint produced `Kavach is ready at http://localhost:4173` and `PostgreSQL: connected`.
- The browser retry did not produce an authenticated scan result; the browser automation session then became unavailable. No repair approval, patch execution or report export is claimed.

Result: BLOCKED by the browser/backend session lifecycle. Required next action is to start Kavach with `npm start` in a persistent terminal before opening the browser, then rerun the authenticated journey.

## Regression baseline

- Host Node suite: 124/124 passed.
- Python suite: 15/15 passed.
- Deterministic benchmark: completed.
- `git diff --check`: passed.
- Latest Multipass evidence remains `testing/results/multipass-20261125T080054Z/` and remains green.
