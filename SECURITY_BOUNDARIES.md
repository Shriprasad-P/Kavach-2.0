# Security boundaries

- Firebase authentication gates account-scoped API access.
- Requests are restricted to the local host and protected with origin and security headers.
- Source inputs are size-bounded and path-validated.
- Docker checks use restricted temporary workspaces with no Docker socket mount.
- Repair proposals require backend approval and run in isolated snapshots.
- New Kavach 2.0 features are disabled by default.
- Model output is untrusted evidence and cannot directly modify the original repository.
