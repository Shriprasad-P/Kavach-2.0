# Multipass verification evidence — 2026-11-24

## Host and image

- `multipass version`: `1.17.2+mac`; daemon responded.
- `multipass get local.driver`: `qemu`.
- `multipass list` before launch: `No instances found.`
- `multipass find --force-update 24.04`: exit `0`; Ubuntu 24.04 LTS release `20261017` available.
- Official SHA-256 for `ubuntu-24.04-server-cloudimg-arm64.img`: `50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e`.
- `multipass launch 24.04 --name kavach-security-test --cpus 2 --memory 4G --disk 20G`: exit `0`; Multipass displayed `Verifying image` and launched the VM.

## VM evidence

`multipass info kavach-security-test` reported Ubuntu 24.04.5 LTS, image hash prefix `50e24e1fb79e`, 2 CPUs, 3.8 GiB available memory and 19.3 GiB available disk. `Mounts: --` was reported.

Guest checks reported:

- `arch=aarch64`
- `cpus=2`
- `memory=3995156KiB`
- root filesystem: 19 GiB
- `host_path_visible=no`
- `original_project_not_present_before_transfer=yes`

## Actual project test

Command:

```text
KAVACH_MULTIPASS_RESULT_DIR=testing/results/multipass-verified-20261124 ./testing/multipass/run.sh
```

The script ran inside the real VM and exited `1`. The Node suite executed 104 tests: 96 passed and 8 failed. Observed failures included Node.js `v18.19.1` from Ubuntu 24.04, despite Kavach declaring Node.js `>=22`, causing Firebase/Jose `ERR_REQUIRE_ESM` errors and related repair-status assertion failures. This result is classified `FAILED`, not a successful repair verification.

The harness was corrected during this verification to transfer all root `.mjs` modules, `benchmarks`, `vendor`, and to set `COPYFILE_DISABLE=1` for macOS tar creation. Shell syntax and `git diff --check` passed after the correction.

## Cleanup and integrity

- The script's cleanup removed the newly created VM.
- Final `multipass list`: `No instances found.`
- The project was transferred as an archive; no host filesystem mount was used.
- The host Git worktree had no source changes from the VM execution; only the harness/documentation/evidence changes recorded in this checkpoint are present.
