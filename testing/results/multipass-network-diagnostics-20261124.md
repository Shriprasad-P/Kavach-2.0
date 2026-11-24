# Multipass network/cache diagnostics — 2026-11-24

## Checksum verification

Canonical `SHA256SUMS` reports:

```text
50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e *ubuntu-24.04-server-cloudimg-arm64.img
```

This matches Multipass's expected hash in `/Library/Logs/Multipass/multipassd.log`.

Multipass recorded these actual hashes during separate launch attempts:

```text
fb69d3c03c134ed679f919562cc36159de6b148963649131907d69b46f94fa3b
df43c601154b82b95f66b7da9bd0d583562a5a3f1a03eddd922bc957b5442e52
ac0c7e174e202fd3bf22d889742e4eb9e4f010a88b8bc8c10befd2a6ed08ab9b
```

All differ from Canonical's checksum.

## URL and network evidence

Multipass daemon URL:

```text
https://cloud-images.ubuntu.com/releases/server/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-arm64.img
```

The URL returned HTTP 301 to the Canonical `/releases/noble/...` path, then HTTP 200 with `Content-Length: 616522752`, `Accept-Ranges: bytes`, and the expected content type.

The daemon log repeatedly recorded `OperationCanceledError: Operation canceled`, followed by `Failed to get ...: Operation canceled - trying cache.` No proxy-related environment variables were set in the inspecting shell.

## Cache inspection

No files were found at either:

```text
/System/Volumes/Data/private/var/root/Library/Caches/multipassd/network-cache
/var/root/Library/Caches/multipassd/network-cache
```

No privileged commands, daemon unload/load operations, cache deletion, driver changes, or verification bypasses were performed.

## Authorized recovery attempt

The exact plist existed and `multipass list` returned `No instances found.` The exact network-cache directory was absent, so deletion was not needed. The command runner rejected the combined deletion command before execution because it contained a recursive removal operation; a second attempt omitted deletion. macOS then returned:

```text
sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper
sudo: a password is required
```

Therefore daemon unload/reload, metadata refresh after recovery, and the post-recovery launch were not executed. No host or Multipass data was changed.
