# Known limitations

- Advanced detection, attack-path exploration, and the AI fix agent are not enabled by default.
- The normalized finding contract and bounded attack-path records are implemented, but the frontend does not yet provide a full interactive attack graph.
- Semgrep is not installed/configured in this environment, so only adapter and normalization tests are available; no live Semgrep scan is claimed.
- The AI feature currently provides optional structured repair explanation. It does not train a model or autonomously generate executable patches.
- The current AI repair integration is dependency/source-handler focused; broader multi-language patch generation remains future work.
- Live Phase 4 verification used only the local Ollama provider. Codex and Gemini provider execution remains unverified.
- Semgrep is integrated but unavailable on this host; enabling `KAVACH_SEMGREP` reports an explicit unavailable state and does not disable AST detection.
- The advanced findings and attack-path UI is report-based; a separate interactive graph view is not implemented.
- Existing static evidence does not prove runtime exploitability.
- Multipass availability depends on the host installation; Docker remains the local fallback when Multipass is unavailable.
- The pinned Docker image has no offline npm package cache, so isolated dependency installation cannot complete without the documented cache or approved dependency source.
- The final authenticated browser scan did not complete within the verification window; browser repair approval and report export remain unverified.
- The Google `google.adk` Python runtime is not installed in this checkout. The implemented bridge is an opt-in provider-adapter orchestration boundary with the same structured agent contract; live Google ADK runtime execution still requires an explicitly pinned ADK dependency and separate verification.
