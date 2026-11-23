# Dependency Detection and Self-Healing Eligibility Fix

## Root cause

Kavach already scanned npm lockfile entries, but the repair eligibility engine required every affected package to be declared directly in `package.json`. That made valid transitive findings appear as if dependency evidence was missing. The OSV parser already read fixed versions from range events, but the finding did not retain the dependency graph needed to explain the result.

## Implementation

- npm lockfile v2/v3 `packages` entries now retain exact installed paths.
- npm lockfile v1 nested `dependencies` entries are traversed.
- Parent package and dependency-chain information are recorded.
- Direct, dev, optional, peer, and transitive relationships are distinguished.
- Multiple instances of the same package/version are merged without losing locations.
- Missing, invalid, and package.json/lockfile mismatch conditions are recorded as diagnostics.
- OSV evidence is classified as `VERIFIED_FIX_AVAILABLE`, `NO_FIX_RECORDED`, `ADVISORY_DATA_INCOMPLETE`, `PARSING_ERROR`, or `VERSION_NOT_AFFECTED` before eligibility is evaluated.
- Affected ranges, introduced/fixed/last_affected events, withdrawn state, aliases, and the original advisory evidence are retained on findings.
- Fixed versions are limited to the affected range containing the installed version and are never invented.
- A missing verified fix produces `NEEDS_DEVELOPER_REVIEW`; no version is invented.
- Transitive findings no longer fail with the incorrect “package.json does not declare” message. They remain blocked only when the current repair handler cannot establish a safe parent-package update path.
- Direct exact dependencies with a verified fix can remain eligible for the existing approval-gated repair flow.

## Reported advisory evidence

For `GHSA-6j4f-fj2g-mc7p` / `CVE-2026-102276`, OSV currently reports:

- `brace-expansion` 1.x fixed at `1.1.19`.
- `brace-expansion` 2.x fixed at `2.1.5`.
- `brace-expansion` 3.x fixed at `3.0.7`.
- `brace-expansion` 4.x fixed at `5.0.10` for the affected 4.x range.

Kavach does not choose a version outside the installed release’s verified advisory evidence.

## Verification

- Dependency graph and OSV classification tests: 14 passed.
- Full Node suite: 96 passed.
- Python self-healing tests: 15 passed.
- Direct `brace-expansion@1.1.18` with exact package.json evidence: `ELIGIBLE`, fixed version `1.1.19`, `LOW RISK`.
- Transitive `brace-expansion@2.1.4` through `glob@10.3.10`: parent and chain recorded; repair remains `BLOCKED` with a safe-parent-update explanation.
- OSV live query returned both `GHSA-6j4f-fj2g-mc7p` and `CVE-2026-102276` for `brace-expansion@1.1.18`.
- The frontend now shows the vulnerability status and reason, affected relationship, parent/chain, verified fixed version, and keeps repair disabled unless the backend returns `ELIGIBLE`.
- Unauthenticated dashboard access remains protected with HTTP 401.
- PostgreSQL and Docker status endpoints remain healthy.

No package manifest or original repository was modified by these tests.
