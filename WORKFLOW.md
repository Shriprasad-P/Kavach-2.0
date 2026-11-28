# Kavach workflow

How a review moves from choosing a project to a verified fix. Kavach never writes to your repository: every fix is applied to a disposable copy, verified there, and you apply the approved diff yourself through Git.

## End-to-end flow

```mermaid
flowchart TD
  A["Choose project and model<br/>Folder or Git URL"] --> B["Scan<br/>Patterns, OSV, Cloudflare audit"]
  B --> C["Review findings<br/>Dependency, source, audit"]
  C --> D["Propose a fix<br/>Built-in repair or agent"]
  D --> E["Developer approves<br/>Reviews the diff first"]
  E --> F["Verify in isolation<br/>Docker tests, then rescan"]
  F -->|VERIFIED| G["Apply through Git<br/>Kavach never edits the repo"]
  F -.->|"FAILED: retry with feedback (max 3 attempts)"| D

  classDef model fill:#EEEDFE,stroke:#534AB7,color:#3C3489
  classDef safety fill:#E1F5EE,stroke:#0F6E56,color:#085041
  class B,D model
  class F safety
```

Purple steps use a model or agent; the green step is the isolated safety check; the rest are you or the Kavach UI.

## Stages

1. **Choose project and model.** A local folder or public HTTPS Git repository, plus a provider and model: Ollama, Apple MLX, Apple Foundation Models, Codex CLI or Gemini CLI. Cloud providers need explicit consent for the review.
2. **Scan.** Deterministic source patterns, an OSV lookup of exact dependency versions, and the six-phase Cloudflare security audit run with the selected model. Docker test runs, attack-path exploration and Semgrep are optional. Results are saved to local PostgreSQL history.
3. **Review findings.** Results are grouped as dependency CVEs, pattern leads, and Cloudflare audit findings, each with its own repair actions.
4. **Propose a fix.**
   - Dependency CVEs use the built-in upgrade handler, which only proposes a version that OSV says is fixed. No model is involved.
   - Code findings go to the ADK Fix Generation Agent (**Fix with agent**). It returns exact find/replace edits (or a single `old_text`/`new_text` replacement), and Kavach builds the unified diff itself. If the edits do not apply, repeat a fix that already failed, or touch files outside the scanned snapshot, the agent is told why and asked again, up to 3 times per request.
   - The server keeps the agent's diff for one hour, so the patch you approve is exactly the one the agent produced.
5. **Developer approves.** You see the exact diff, its risk class (agent fixes are HIGH RISK), and, for audit findings, which model will re-audit the fix. Nothing runs until you click **Approve and apply in isolation**.
6. **Verify in isolation.** Kavach copies the snapshot into a disposable workspace, checks the original file hashes, applies the diff, runs `npm test` in the network-disabled Docker sandbox, then confirms the original finding is gone (see the next section).
7. **Apply through Git.** A VERIFIED fix is applied by you through your normal Git workflow.

## Fix and verification routes

```mermaid
flowchart LR
  subgraph F[Finding]
    F1["Dependency CVE<br/>From OSV"]
    F2["Pattern lead<br/>Deterministic rule"]
    F3["Audit finding<br/>Cloudflare skill"]
  end
  subgraph X[Fix]
    X1["Package upgrade<br/>Built-in, no model"]
    X2["Agent patch<br/>Edits become a diff"]
    X3["Agent patch<br/>Retries on failure"]
  end
  subgraph V[Verified by]
    V1["OSV rescan<br/>Advisory gone"]
    V2["Pattern rescan<br/>Same rule and code"]
    V3["Scoped re-audit<br/>Same model"]
  end
  F1 --> X1 --> V1
  F2 --> X2 --> V2
  F3 --> X3 --> V3
```

- **OSV rescan:** the repaired dependency no longer matches the original advisory.
- **Pattern rescan:** matched by file, rule and flagged code rather than line-based IDs, so a fix that only moves a line is not reported as fixed.
- **Scoped re-audit:** the Cloudflare audit runs again (quick profile) on the finding's trace and evidence files plus the changed files (16 at most), with the provider and model that produced the original audit. The issue counts as still present if the fingerprint matches, or the sink file matches together with the entry file or a similar root cause. Cloud providers need consent at approval time.

## Outcomes

| Status | Meaning | Next step |
|---|---|---|
| `VERIFIED` | Tests passed and the rescan or re-audit no longer reports the finding. | Review the diff and apply it through Git. |
| `FAILED` | Tests failed, or the finding is still reported. | **Ask the agent to try again**: the previous diff and the key error lines are sent back to the agent. |
| `PARTIALLY_VERIFIED` | Some checks could not run: no test script, the re-audit did not cover the sink file, or it timed out after 8 minutes. | Read the recorded reason; retry or review manually. |
| `NEEDS_DEVELOPER_REVIEW` | Docker was unavailable, the fix was rejected, or all 3 approved attempts were used. | Fix the finding manually. |

## Safety boundaries

- The original repository is never mounted or modified; repairs run on a disposable copy.
- Agent patches may only modify files that already exist in the scanned snapshot. They cannot create, delete or rename files, or edit `package.json`, lockfiles, `.github/`, secrets or credential paths.
- Approval rechecks the original file hashes; if a file changed after the scan, the repair stops.
- Docker checks run with no network, a read-only source mount, and memory, CPU and process limits.
- Each finding allows at most 3 approved attempts, including agent retries.

## Model guidance

Live checks on a seeded command injection (see [ADK_SETUP.md](ADK_SETUP.md)):

- `qwen2.5-coder` 7B: patches applied in all 3 rounds, but none passed the project's tests, so all were correctly refused.
- `qwen2.5-coder:14b`: fixed it on the first try; tests passed and the scoped re-audit verified it.

Use at least `qwen2.5-coder:14b` locally, or Codex CLI or Gemini CLI with cloud consent. With Ollama, agent calls go through Google's ADK runtime by default (`KAVACH_ADK_RUNTIME=local`); set `KAVACH_PYTHON=.venv-adk/bin/python` after running `scripts/setup-adk.sh`.
