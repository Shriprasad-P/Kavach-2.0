# Kavach ADK setup

ADK self-repair is enabled by default at the application level, but it remains unavailable until its dependency and provider are ready. Set either feature flag to `false` to disable it explicitly.

Create a virtual environment and install the pinned dependency:

```bash
python3 -m venv .venv-adk
.venv-adk/bin/pip install -r requirements-adk.txt
```

The application defaults `KAVACH_ADK_BRIDGE` and `KAVACH_AI_FIX_AGENT` to enabled when they are unset. You can explicitly set either value to `false` and restart Kavach to disable it. Open Settings → ADK configuration and recheck the status.

When using the isolated environment above, set `KAVACH_PYTHON=.venv-adk/bin/python` so the backend diagnostics check the installed ADK package rather than the system Python.

Select the provider and model in New review, enable Use ADK self-repair agents, and run a scan. Cloud providers require their existing sign-in or credentials and explicit per-review cloud consent. Never commit keys. The dashboard never displays secrets or changes `.env` automatically. Applying a repair remains approval-gated and isolated.

The New Review toggle is on by default and saved locally with the other review preferences. Settings → ADK configuration reports whether the pinned dependency, bridge flag, provider and model are ready. If a provider is unavailable, Kavach shows the setup requirement instead of claiming that an analysis ran.

The bridge runs three bounded stages: Detection Analysis, Attack Path, and—only for “Propose fix”—Fix Generation. It receives only validated finding evidence and selected source files. It never applies a patch. Any approved repair continues through Kavach’s existing deterministic validation, isolated workspace, tests and rescan workflow.

The pinned dependency is now verified locally with `google.adk` version `2.15.0`. This confirms installation only; it does not authenticate Gemini or prove a live model call. A live test additionally requires a locally configured `GOOGLE_API_KEY` (or the documented Google credential mechanism). Never place that value in Git, chat, UI text, or logs.
