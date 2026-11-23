# Kavach 2.0 implementation status

Updated: 2026-11-23

## Phase 0 — Safety and compatibility foundation

Status: IN_PROGRESS

Implemented:

- Central feature flags: `advancedDetection`, `attackPathExplorer`, and `aiFixAgent`.
- All three flags default to `false`.
- Local `GET /api/config` reports the active flags.
- Legacy scan behavior is unchanged while flags are disabled.
- Unit coverage for default, opt-in, and false-like values.

Remaining:

- Complete baseline CLI, SARIF, Markdown, provider, database, and Docker evidence capture.
- Add compatibility regression fixtures for the recorded baseline.

## Later phases

| Phase | Status |
| --- | --- |
| 1. Hybrid advanced detection | NOT_STARTED |
| 2. Normalized finding contract | NOT_STARTED |
| 3. Attack path explorer | NOT_STARTED |
| 4. AI fix agent | NOT_STARTED |
| 5. Patch review interface | NOT_STARTED |
| 6. Isolated patch verification | PARTIALLY_IMPLEMENTED |
| 7. Integration and release | IN_PROGRESS |
| 8. Google ADK | NOT_STARTED |

Statuses are evidence-based and will only move to VERIFIED after tests support the acceptance criteria.
