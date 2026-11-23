# Data flow

1. A signed-in user submits a local folder or public HTTPS repository.
2. Kavach creates a bounded source snapshot and validates paths and sizes.
3. The legacy review scans the snapshot and writes reports/history to local PostgreSQL.
4. Optional OSV lookup receives package coordinates, not source code.
5. Restricted Docker checks use temporary snapshots and do not write the original repository.
6. Future Kavach 2.0 engines will receive validated finding bundles only when explicitly enabled.
