# Multipass image verification evidence — 2026-11-24

Host: Apple Silicon arm64, macOS 27.2.1
Multipass: 1.17.2+mac
Driver: qemu

## Commands and results

`multipass find --force-update 24.04`

```text
exit 0
24.04 Ubuntu 24.04 LTS version 20261017
```

`multipass launch 24.04 --name kavach-security-test --cpus 2 --memory 4G --disk 20G`

```text
launch-exit=2
launch failed: Hash of .../ubuntu-24.04-server-cloudimg-arm64.img does not match
expected 50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e
actual ac0c7e174e202fd3bf22d889742e4eb9e4f010a88b8bc8c10befd2a6ed08ab9b
```

Two earlier attempts also failed with the same expected hash and actual digests `fb69d3c03c134ed679f919562cc36159de6b148963649131907d69b46f94fa3b` and `df43c601154b82b95f66b7da9bd0d583562a5a3f1a03eddd922bc957b5442e52`.

Daemon log evidence recorded repeated `OperationCanceledError: Operation canceled`, fallback to cache, the exact Canonical cloud image URL, and verification of the expected hash. No cache deletion, verification bypass, driver change, or manual image substitution was performed.

`multipass list` after the failed launch:

```text
No instances found.
```

Ubuntu 22.04 LTS metadata was inspected only; it was not launched and does not replace the required 24.04 baseline.
