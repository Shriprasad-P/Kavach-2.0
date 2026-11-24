# Kavach ADK setup

ADK is optional and disabled by default.

Create a virtual environment and install the pinned dependency:

```bash
python3 -m venv .venv-adk
.venv-adk/bin/pip install -r requirements-adk.txt
```

Set `KAVACH_ADK_BRIDGE=true` and `KAVACH_AI_FIX_AGENT=true` in the server environment, then restart Kavach. Open Settings → ADK configuration and recheck the status.

Select the provider and model in New review, enable Use ADK self-repair agents, and run a scan. Cloud providers require their existing sign-in or credentials and explicit per-review cloud consent. Never commit keys. The dashboard never displays secrets or changes `.env` automatically. Applying a repair remains approval-gated and isolated.
