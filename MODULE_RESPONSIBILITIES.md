# Module responsibilities

## Existing modules

- Detection and review: `server.mjs`, `audit-workflow.mjs`, and the existing deterministic scanners.
- Persistence: `database.mjs` and PostgreSQL migrations.
- Authentication: `firebase-auth.mjs` and the Firebase client flow in `public/app.js`.
- UI and reports: `public/index.html`, `public/app.js`, and `public/*.css`.
- Isolation: `docker-sandbox.mjs` and `repair-sandbox.mjs`.

## Kavach 2.0 boundaries

`feature-flags.mjs` owns only feature-flag parsing. Future AST, graph, patch, and verification modules must remain separate from the legacy scanner and must be gated by the corresponding flag.
