# Known limitations

- Advanced detection, attack-path exploration, and the AI fix agent are not enabled by default.
- The normalized finding contract and bounded attack-path records are implemented, but the frontend does not yet provide a full interactive attack graph.
- Semgrep is not installed/configured in this environment, so only adapter and normalization tests are available; no live Semgrep scan is claimed.
- The AI feature currently provides optional structured repair explanation. It does not train a model or autonomously generate executable patches.
- The current AI repair integration is dependency/source-handler focused; broader multi-language patch generation remains future work.
- Live Phase 4 verification used only the local Ollama provider. Codex and Gemini provider execution remains unverified.
- Existing static evidence does not prove runtime exploitability.
- Multipass availability depends on the host installation; Docker remains the local fallback when Multipass is unavailable.
