# Kavach ADK setup

ADK is optional and disabled by default.

Create a virtual environment and install the pinned dependency:

```bash
python3 -m venv .venv-adk
.venv-adk/bin/pip install -r requirements-adk.txt
```

Set `KAVACH_ADK_BRIDGE=true` and `KAVACH_AI_FIX_AGENT=true` in the server environment, then restart Kavach. Open Settings → ADK configuration and recheck the status.

When using the isolated environment above, set `KAVACH_PYTHON=.venv-adk/bin/python` so the backend diagnostics check the installed ADK package rather than the system Python.

Select the provider and model in New review, enable Use ADK self-repair agents, and run a scan. Cloud providers require their existing sign-in or credentials and explicit per-review cloud consent. Never commit keys. The dashboard never displays secrets or changes `.env` automatically. Applying a repair remains approval-gated and isolated.

The New Review toggle is saved locally with the other review preferences, but it does not enable the backend bridge. The server must still be started with both flags enabled. Settings → ADK configuration reports whether the pinned dependency, bridge flag, provider and model are ready. If the toggle is enabled while the bridge is disabled, Kavach shows the setup requirement instead of attempting an analysis.

The bridge runs three bounded stages: Detection Analysis, Attack Path, and—only for “Propose fix”—Fix Generation. It receives only validated finding evidence and selected source files. It never applies a patch. Any approved repair continues through Kavach’s existing deterministic validation, isolated workspace, tests and rescan workflow.

The pinned dependency is now verified locally with `google.adk` version `2.15.0`. This confirms installation only; it does not authenticate Gemini or prove a live model call. A live test additionally requires a locally configured `GOOGLE_API_KEY` (or the documented Google credential mechanism). Never place that value in Git, chat, UI text, or logs.
