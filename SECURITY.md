# Kavach 2.0 security controls

- New detection, attack-path, and AI features are disabled by default.
- Model input is limited to selected repository evidence; repository text is treated as untrusted data.
- The model cannot choose a dependency version, bypass eligibility, approve a repair, or execute commands.
- Proposals are validated deterministically before approval and again before isolated verification.
- Repair work uses a temporary workspace, never the original repository branch.
- Original file hashes are recorded in proposals and checked after staging.
- Docker verification uses no network, read-only container roots, dropped capabilities, bounded CPU/memory/PIDs, and temporary writable storage.
- Failed tests, failed rescans, timeouts, unavailable providers, malformed responses, and hash mismatches cannot produce `VERIFIED`.
- Approval is recorded against the authenticated user and repair job.
- ADK bridge requests are bound to the authenticated scan, finding and revision, reject unsafe paths and stale evidence inputs, require explicit cloud consent for cloud providers, and cannot write files or execute commands.
- Reports preserve checks, errors, evidence locations, and final status.
- Phase 4 verification covered provider-independent failures and a live local Ollama workflow. The live model supplied explanation only; deterministic validation selected the executable proposal.
- Opt-in Semgrep runs against a temporary snapshot of validated files and the snapshot is deleted after the run. Semgrep output is path-normalized before entering the finding contract.
- ADK diagnostics are read-only: they do not enable flags, install dependencies, write `.env`, expose secrets, switch providers, or apply patches.

This document describes source-level controls. It is not a claim that the platform has passed a deployment-level penetration test or that all static findings are exploitable.

## Phase 5 audit conclusion

The final audit re-ran 124 Node tests and 15 Python self-healing tests successfully. Multipass evidence verifies non-root, network-disabled, read-only Docker source testing with resource limits and original-repository protection. No automatic patch execution or unresolved-to-`VERIFIED` path was introduced.

Live Semgrep, dependency-repair success without the required offline npm cache, and the authenticated browser journey remain unverified. These limitations do not justify weakening isolation or approval controls.

The blocker-resolution attempt preserved those boundaries: no arbitrary Semgrep installation, image replacement, network-enabled repair, automatic approval, or source-repository mount was used. The browser failure was recorded as an unavailable runtime/session condition rather than bypassed.

The authorized cache test preserved the same boundaries: the npm cache was mounted read-only, copied only into the disposable container's writable temporary filesystem, and all repair commands ran with `network=none`, non-root UID, read-only root, dropped capabilities and resource limits. An unresolved rescan remained non-success.
