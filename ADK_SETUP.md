# Kavach ADK setup

ADK self-repair is enabled by default at the application level, but it remains unavailable until its dependency and provider are ready. Set either feature flag to `false` to disable it explicitly.

Create a virtual environment and install the pinned dependency:

```bash
python3 -m venv .venv-adk-runtime
.venv-adk-runtime/bin/pip install -r requirements-adk.txt
```

The application defaults `KAVACH_ADK_BRIDGE` and `KAVACH_AI_FIX_AGENT` to enabled when they are unset. You can explicitly set either value to `false` and restart Kavach to disable it. Open Settings → ADK configuration and recheck the status.

When using the isolated environment above, set `KAVACH_PYTHON=.venv-adk-runtime/bin/python` so the backend diagnostics check the installed ADK package rather than the system Python.

Select the provider and model in New review, enable Use ADK self-repair agents, and run a scan. Cloud providers require their existing sign-in or credentials and explicit per-review cloud consent. Never commit keys. The dashboard never displays secrets or changes `.env` automatically. Applying a repair remains approval-gated and isolated.

The New Review toggle is on by default and saved locally with the other review preferences. Settings → ADK configuration reports whether the pinned dependency, bridge flag, provider and model are ready. If a provider is unavailable, Kavach shows the setup requirement instead of claiming that an analysis ran.

The bridge runs three bounded provider calls: Detection Analysis, Attack Path, and—only for “Propose fix”—Fix Generation. It receives only validated finding evidence and selected source files. The current request path does not instantiate a Google ADK `Agent` or `Runner`; `google-adk` is checked by the settings diagnostic but is not used to execute these calls. Installing it therefore does not prove a Google ADK runtime integration or a live model call.

The Fix Generation Agent returns exact find/replace edits (each `find` must appear exactly once in the file), and Kavach builds the unified diff from them. Small local models handle this far more reliably than writing diffs. A unified diff is still accepted. If the fix doesn't parse, doesn't apply, or repeats a fix that already failed, the agent is told exactly why and asked again, up to 3 times per request. If an approved fix fails its tests or the re-audit, **Ask the agent to try again** sends the previous diff and the key error lines to the agent for a different fix. Retries count toward the per-finding limit of 3 approved attempts, after which the finding needs developer review.

After “Propose fix with ADK”, choose **Use this agent fix** to turn the agent’s diff into a repair job (handler `adk-agent-patch`, risk class HIGH RISK). The server keeps the agent’s diff for one hour and uses that copy, not one sent by the browser. Before creating the job it checks that the diff applies cleanly, touches only existing files from the scanned snapshot, does not touch manifests, lockfiles or CI workflows, and that those files have not changed since the agent read them. Nothing is applied until you click **Approve and apply in isolation**. Kavach then copies the snapshot to a disposable workspace, applies the diff, runs `npm test` in the offline Docker sandbox and rescans for the original finding. A VERIFIED result means you can apply the shown diff through your normal Git workflow; Kavach never writes to your repository. Agent patches are offered for source-code findings, including findings from the Cloudflare six-phase security audit skill: every audit record that wasn't rejected has **Fix with agent**. The agent always gets the files named in the finding's trace and evidence, even in large projects. Projects without an npm test script are applied and rescanned, but the result is PARTIALLY_VERIFIED, not VERIFIED. For an audit finding, after the tests pass, Kavach re-runs the Cloudflare audit (quick profile) on the fixed copy. It is limited to the finding's trace and evidence files plus the files the fix changed (16 at most), and uses the same provider and model as the original review. If the re-audit still reports the issue (same fingerprint, or same sink file with the same entry file or a similar root cause), the result is FAILED and the matched finding is shown. If it no longer reports the issue and its coverage includes the sink file, the result is VERIFIED. If the re-audit can't run, doesn't cover the sink file, or times out after 8 minutes, the result is PARTIALLY_VERIFIED with the reason. Codex CLI and Gemini CLI re-audits send the fixed files to that provider, so cloud consent must be on when you approve. Dependency advisories still use the built-in upgrade handler (“Use Kavach built-in repair instead”).

The selected provider determines authentication. Gemini CLI uses its own sign-in; local model providers require their local service; direct Google API credentials are needed only for a future integration that calls that API. Never place credentials in Git, chat, UI text, or logs.


### Live check with a 7B local model (2026-11-28)

Using `qwen2.5-coder:latest` (7B) on a small Node project with a command injection:

- The quick Cloudflare audit ran for about 7.5 minutes and reported no findings, so the injection was missed. The deterministic `shell-input` rule also misses it, because the concatenated variable is called `name`.
- With the finding seeded, the agent produced a patch that applied in all 3 rounds. Each was correctly refused by the project's test: stripping `.` broke `q1.txt`, `execFile` was used without being imported, and an uninstalled package was required. No broken fix was accepted.
- The re-audit step therefore never ran live with the 7B model.

With `qwen2.5-coder:14b` on the same seeded finding, the first agent fix replaced the shell `exec` with `fs.readFile`. The Docker test passed, and the scoped Cloudflare re-audit with 14b (about 8 minutes, `src/runner.js` and `src/server.js`) no longer reported the injection: **VERIFIED**. That re-audit run was itself `incomplete` (gaps elsewhere) but covered the sink file, and the result message now says so. The fix still allows `../` in the report name (path traversal, a different issue), which this re-audit did not flag, so review the diff before applying it.

- For agent fixes, use at least `qwen2.5-coder:14b` locally, or Codex CLI or Gemini CLI with cloud consent.
