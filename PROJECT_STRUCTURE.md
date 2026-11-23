# Project structure

- `server.mjs` — local HTTP API and scan orchestration.
- `public/` — browser UI, report rendering, exports, and authentication client.
- `database.mjs` and `migrations/` — PostgreSQL persistence and additive schema changes.
- `audit-workflow.mjs` — existing six-phase model-assisted review.
- `docker-sandbox.mjs` and `repair-sandbox.mjs` — restricted execution and isolated repair workflows.
- `self_healing/` and `self-healing.mjs` — repair engine integrations and tests.
- `testing/` — Multipass/Docker test harnesses, fixtures, and recorded results.
- `tests/` — Node.js regression and dependency/self-healing tests.

Generated documentation renders and local caches are ignored by Git.
