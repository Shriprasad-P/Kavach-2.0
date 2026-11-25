# Semgrep live verification

Date: 2026-11-25

## Environment

- Python: `3.12.14`
- Environment: `.venv-semgrep-312`
- Semgrep: `1.187.0`
- Platform wheel: `macosx_11_0_arm64`
- Source: official PyPI/files.pythonhosted.org URL
- Official wheel SHA-256: `a44a8f486719e69fe38c451c70b4808bed5532bbcb4c25a8dd04a74617dfcca0`
- Downloaded wheel SHA-256: `a44a8f486719e69fe38c451c70b4808bed5532bbcb4c25a8dd04a74617dfcca0`

## Transfer diagnosis

- PyPI JSON connectivity succeeded.
- No HTTP, HTTPS or ALL proxy variables were configured.
- The single pip transfer stalled at approximately 17.3 MB of the 53.7 MB wheel and was cancelled.
- The exact official wheel was then downloaded using eight HTTP byte ranges with retries.
- Every range completed at the expected length and the reconstructed wheel matched the official SHA-256.

## Commands

```text
.venv-semgrep-312/bin/python --version
.venv-semgrep-312/bin/python -m pip install semgrep==1.187.0
.venv-semgrep-312/bin/semgrep --version
```

The final installation used the verified local copy of the exact PyPI wheel; dependencies were resolved from the official package index/cache.

## Live scans

A local Semgrep rule matching `eval(...)` was run against two synthetic JavaScript fixtures:

- Vulnerable fixture: 1 finding, 0 errors, Semgrep exit 0.
- Patched fixture: 0 findings, 0 errors, Semgrep exit 0.

The Kavach adapter was also run with the same rule:

- Vulnerable fixture: `state=complete`, 1 normalized finding, `engine=semgrep`, `status=needs_validation`.
- Patched fixture: `state=complete`, 0 normalized findings.

No Kavach source files or system Python installations were changed.
