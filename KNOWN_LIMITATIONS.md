# Known limitations

- Advanced detection, attack-path exploration, and the AI fix agent are not enabled by default.
- The normalized finding contract and bounded attack-path records are implemented, but the frontend does not yet provide a full interactive attack graph.
- Semgrep is not installed/configured in this environment, so only adapter and normalization tests are available; no live Semgrep scan is claimed.
- The AI feature currently provides optional structured repair explanation. It does not train a model or autonomously generate executable patches.
- The current AI repair integration is dependency/source-handler focused; broader multi-language patch generation remains future work.
- Live Phase 4 verification used only the local Ollama provider. Codex and Gemini provider execution remains unverified.
- The ADK dashboard checks the Python environment used by the Kavach server; installing ADK in a separate virtual environment requires restarting Kavach with that environment.
- Semgrep is integrated but unavailable on this host; enabling `KAVACH_SEMGREP` reports an explicit unavailable state and does not disable AST detection.
- The advanced findings and attack-path UI is report-based; a separate interactive graph view is not implemented.
- Existing static evidence does not prove runtime exploitability.
- Multipass availability depends on the host installation; Docker remains the local fallback when Multipass is unavailable.
- Multipass is installed and compatible on this Mac, but the 2026-11-24 Ubuntu 24.04 ARM64 launch was blocked by an image hash mismatch before VM creation. The image cache was not deleted automatically.
- The pinned Docker image has no offline npm package cache, so isolated dependency installation cannot complete without the documented cache or approved dependency source.
- The final authenticated browser scan did not complete within the verification window; browser repair approval and report export remain unverified.
- The implemented bridge is opt-in and uses Kavach's provider adapter contract; the pinned Google ADK runtime is installed only in a separate project virtual environment and is not part of the Node server process.
- `google-adk==2.15.0` now installs in a temporary virtual environment and imports successfully. The live Gemini ADK call remains blocked because no `GOOGLE_API_KEY` or Vertex AI credentials are configured; no live provider success is claimed.
- Multipass Ubuntu 24.04 ARM64 image verification now succeeds after the manual daemon restart. The VM itself is isolated and cleaned up correctly, but the current script installs Ubuntu's Node.js 18 while Kavach declares Node.js >=22; the final in-VM suite therefore produced 96/104 passing Node tests and remains a failed compatibility verification until the runtime provisioning is corrected.
- The Multipass runtime is now corrected to verified Node.js v22.14.0 ARM64. The remaining blocker is application behavior: three source-repair tests fail under the correct runtime because returned verification statuses differ from their expected values.

## Final Phase 5 audit update

- The previous Multipass source-repair failures are resolved; the latest VM run is 124/124 Node tests and 15/15 Python tests.
- Semgrep live execution remains unavailable because the executable is not installed.
- Dependency-repair success remains blocked by the missing offline npm cache; `ENOTCACHED` is reported as failure/incomplete.
- The authenticated browser workflow could not start a new scan because the local application returned `Failed to fetch`. No browser repair or export success is claimed.
