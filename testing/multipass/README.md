# Multipass test environment

This directory contains a host-side launcher for a disposable Ubuntu VM. It deliberately does not mount the Kavach source directory into the VM. The launcher transfers a temporary source archive instead.

## Proposed VM

- Ubuntu 24.04 LTS
- 4 vCPUs
- 8 GiB RAM
- 20 GiB disk
- Docker Engine installed inside the VM
- No host filesystem mount
- Only the temporary test archive is copied into the VM

The host must have Multipass installed and its daemon running. The current development Mac does not have the `multipass` command, so no VM was created in this run.

## Run

```sh
bash testing/multipass/run.sh
```

The script creates or reuses `kavach-self-healing`, installs VM-local dependencies, runs the Python and Node tests, and runs the repeated fixture passes inside the VM's Docker Engine. It does not delete the VM automatically.

Explicit teardown, only when the VM is no longer needed:

```sh
multipass delete kavach-self-healing
multipass purge
```
