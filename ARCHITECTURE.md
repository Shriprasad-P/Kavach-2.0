# Kavach architecture

Kavach remains a local-first Node.js application with a browser frontend, Firebase authentication, local PostgreSQL history, deterministic scanning, optional model providers, and restricted Docker checks.

The Kavach 2.0 capabilities are additive. Their feature flags are read once at server startup and default to disabled:

- `KAVACH_ADVANCED_DETECTION`
- `KAVACH_ATTACK_PATH_EXPLORER`
- `KAVACH_AI_FIX_AGENT`

The legacy six-phase review and existing exports remain the compatibility baseline. New engines must consume validated snapshots and must not write to the original repository.
