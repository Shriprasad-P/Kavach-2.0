# Kavach architecture

Kavach remains a local-first Node.js application with a browser frontend, Firebase authentication, local PostgreSQL history, deterministic scanning, optional model providers, and restricted Docker checks.

The Kavach 2.0 capabilities are additive. Their feature flags are read once at server startup and default to disabled:

- `KAVACH_ADVANCED_DETECTION`
- `KAVACH_ATTACK_PATH_EXPLORER`
- `KAVACH_AI_FIX_AGENT`
- `KAVACH_SEMGREP`
- `KAVACH_ADK_BRIDGE`

The legacy six-phase review and existing exports remain the compatibility baseline. New engines must consume validated snapshots and must not write to the original repository.

When `KAVACH_SEMGREP=true`, the backend copies the validated in-memory snapshot into a disposable temporary directory, invokes the bounded Semgrep adapter, normalizes only safe repository-relative results, and removes the directory in a `finally` block. Semgrep is optional and its unavailable state does not prevent AST scanning.

Normalized advanced findings and bounded attack paths are displayed in the existing report view and included additively in Markdown and SARIF output. Existing source-pattern and audit records retain their original shapes.

When `KAVACH_ADK_BRIDGE=true`, the local bridge orchestrates detection analysis, attack-path validation and fix generation through the selected existing provider adapter. It receives only the validated snapshot and returns a reviewable proposal; patch application remains in the existing approval-gated Docker workflow.
