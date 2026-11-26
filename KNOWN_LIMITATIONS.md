# Known limitations

- Advanced detection and attack-path exploration remain opt-in. The AI fix agent is enabled by default but supports only the bounded handlers described below.
- The normalized finding contract and bounded attack-path records are implemented, but the frontend does not yet provide a full interactive attack graph.
- Semgrep is installed and its live adapter was verified with the explicit `p/security-audit` ruleset. `auto` is not supported with metrics disabled; use an explicit ruleset.
- The ADK repair agent can propose an exact single-file source replacement for the confirmed JavaScript/TypeScript command-injection handler. It cannot edit the repository directly; validation, user approval, isolated Docker tests and rescan remain required.
- Broader multi-language patch generation remains unsupported.
- The Codex CLI login check succeeds on this host, but a complete Codex-assisted audit has not been verified.
- The ADK dashboard checks the Python environment used by the Kavach server; installing ADK in a separate virtual environment requires restarting Kavach with that environment.
- The advanced findings and attack-path UI is report-based; a separate interactive graph view is not implemented.
- Existing static evidence does not prove runtime exploitability.
- Docker is the verified local repair runtime. Multipass is installed, but its earlier image-hash and Node 18 failures are historical; the corrected Node 22 run passed its tests.
- Dependency repair runs without network access. Its Docker container needs a populated `KAVACH_OFFLINE_NPM_CACHE`; a cached lodash fixture completed verification, while an empty cache returns `ENOTCACHED` and blocks repair.
- The final authenticated browser scan did not complete within the verification window; browser repair approval and report export remain unverified.
- `google-adk==2.15.0` is installed in `.venv-adk`; a live synthetic local Ollama ADK analysis and exact-replacement proposal succeeded.

## Final Phase 5 audit update

- The latest local test run passed 134 Node tests and 15 Python self-healing tests, plus Docker-backed source repair checks.
- Dependency repairs need a populated `KAVACH_OFFLINE_NPM_CACHE` to keep Docker verification network-disabled. Without the relevant package metadata/tarballs, npm returns `ENOTCACHED`; a cached lodash repair fixture completed verification.
- The authenticated browser workflow could not start a new scan because the local application returned `Failed to fetch`. No browser repair or export success is claimed.
