# Self-healing test repositories

These are disposable, controlled fixtures for the Kavach repair handler. They are not production repositories and must never be used as real application input.

| Fixture | Expected result |
|---|---|
| `01-vulnerable-dependency` | Eligible; proposal targets lodash `4.17.21`; verification depends on Docker/npm cache and OSV availability. |
| `02-no-fixed-version` | Not eligible because the controlled finding has no verified fixed version. |
| `03-incompatible-constraint` | Not eligible because the package declaration uses a version range. |
| `04-tests-fail` | Eligible proposal; isolated verification must not succeed. With the current offline Docker policy, dependency installation can fail before the intentionally non-zero test command runs. |
| `05-already-fixed` | No targeted finding; no repair job should be created. |

Each fixture contains `repair-fixture.json`, which defines the expected controlled test condition. The repeated-pass runner records this metadata separately from scanner output and never treats it as proof that an OSV lookup succeeded.
