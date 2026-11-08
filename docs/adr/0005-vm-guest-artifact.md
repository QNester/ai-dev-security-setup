# ADR 0005: VM lifecycle runs a Linux guest artifact

## Status

Accepted, implemented experimentally. Host orchestration, artifact pinning,
guest lifecycle proxying, and state-driven cleanup are in place. Real macOS
verification of writable shared-tree permission mapping, the controlled proxy,
and PTY/review behaviour is still required.

## Context

The macOS binary cannot execute the Linux lifecycle. A VM backend must therefore
run a Linux `sandboxctl` artifact inside a Lima/UTM guest; the host binary is an
orchestrator, not a second implementation of accounts, ACLs, nftables, or
Bubblewrap.

The guest artifact creates state inside the VM, mounts only the selected shared
tree, and must not receive the owner home, Docker socket, host credentials, or
arbitrary host paths. The host must be able to copy a pinned artifact into the
guest, start/stop/delete the VM, and proxy `install`, `update`, `uninstall`,
`enter`, and `review` without shell wrappers.

## Decision

Phase 5 will use a version-matched Linux guest artifact. The host will:

- manage a named Lima/UTM instance;
- copy the Linux binary and a strict config into the guest through the provider;
- execute it as the guest root/owner with argv-only commands;
- keep guest state inside the VM and remove the instance on uninstall when
  requested;
- mount only the shared tree, not the host home, and use a controlled proxy or
  no-network policy for strict mode.

The guest artifact must be pinned by digest or version. A host binary must refuse
to use an artifact whose version does not match. The VM must be disposable:
deleting it removes guest state.

## Implementation

The host requires `--linux-artifact` (or `SANDBOXCTL_LINUX_ARTIFACT`, falling
back to `sandboxctl-linux-<arch>` next to the host binary). The artifact must be
an executable ELF binary for the guest architecture, may be pinned with
`--linux-artifact-sha256`, and is copied to
`/usr/local/libexec/sandboxctl-guest` inside the guest. The host verifies the
guest SHA-256 and runs `sandboxctl version --json`; the build version and VCS
revision must match the host binary. Lima 1.0 or newer is required, and the
Ubuntu 24.04 minimal cloud image is pinned to a dated release with per-architecture
digests.

Host state records the provider, instance, synthetic guest owner, fixed guest
paths, artifact identity, and the exact Linux guest config. The guest lifecycle
runs as argv-only `sudo` commands through `limactl shell`; `limactl` itself runs
as the workstation owner. The host rejects a reused instance unless Lima's
effective configuration matches the expected architecture and exposes exactly
one writable shared-tree mount at the guest path; the guest lifecycle probes
passwordless sudo with `sudo -n true` before mutation, and a newly created
instance that violates the mount policy is deleted. `enter` and `review` map only paths inside the host shared tree into the
guest. `uninstall` removes the guest lifecycle and deletes the
instance unless `--keep-vm` is supplied. Rollback deletes a newly created
instance and uninstalls a partially applied guest lifecycle.

## Consequences

The lifecycle is enabled experimentally. Real macOS hosts must still verify:

- writable shared-tree permission mapping across virtiofs/9p/sshfs and Linux
  ACLs, including symlink and ownership behaviour;
- a controlled outbound proxy or no-network policy;
- PTY interaction through `limactl shell`, including `sudo` and terminal resize;
- guest `review` output and exit status propagation.

UTM remains a manual alternative and does not satisfy `doctor --backend vm`. No
silent fallback to native Seatbelt is allowed.
