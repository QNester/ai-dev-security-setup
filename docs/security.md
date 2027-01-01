# Security model

## Invariants

The implementation must preserve these invariants as backends are activated:

1. The AI account is non-root, locked, and has no supplementary privileges.
2. Only its home, private temporary directory, and the selected shared tree are
   writable. The owner's home and credentials are not exposed.
3. Vendor installers run as the AI account without shared-tree access. Runtime
   activation happens only after the payload is copied to a fresh root-owned
   tree and passes special-file, privilege-bit, capability, symlink, ACL, and
   write-permission checks. Installer-created credential paths, including
   Codex's `.codex/auth.json`, are never sealed; Codex's `.codex/packages`
   standalone runtime is retained.
4. Review opens a regular file without following a final symlink, verifies its
   identity and size, and exposes only that input. Linux passes the validated
   descriptor to Bubblewrap. macOS uses root-owned staging. Review never loads
   secrets or mounts the complete shared tree.
5. Linux network rules are UID-scoped, fail closed during setup, and allow DNS
   only to configured nameservers. OpenCode and LiteLLM exceptions are narrow.
6. Every changed object is recorded in state or backed up. Uninstall follows
   state, not current configuration. Verification failure rolls back changes.
7. No secret is embedded, committed, or serialized into state.

## Current guarantees

The Linux Phase 2 lifecycle now mutates the host. `install` and `update` create
one locked account, deny the owner home, grant the shared tree, install and seal
the runtime, apply UID-scoped nftables rules, enable systemd units, and install
root-owned symlink launchers. `uninstall` follows the saved state rather than
current flags. Every mutating command requires root and `--yes`.

`enter` builds a Bubblewrap spec, runs it as the AI account, and sources the
AI-owned secrets file inside the sandbox so credentials do not appear in the
Bubblewrap argument list.

Linux `review` validates one shared-tree file as a regular, non-symlink, sized,
UTF-8 text document, opens it with `O_NOFOLLOW`, rewinds the protected
descriptor, and passes it with `--ro-bind-data`. The review sandbox mounts the
AI home for authentication but not the shared tree and does not source the
secrets file. macOS review uses root-owned staging and a dedicated Seatbelt
profile; native Seatbelt remains best-effort and deprecated. The Linux lifecycle
and both review paths still need on-host verification, so parity with the
reference installer is not claimed.

Native macOS now performs a best-effort lifecycle through `dscl`/`dseditgroup`,
`chmod` ACLs, sealed runtime activation, symlink launchers, and per-execution
Seatbelt. It does not install pf anchors or launchd services, so network policy
is profile-only and does not provide Linux parity. Native Seatbelt remains
deprecated.

The macOS VM lifecycle runs a version-matched Linux artifact inside a disposable
Lima guest. The artifact is checked as an executable ELF binary for the guest
architecture, pinned by optional SHA-256, installed under root-owned guest paths,
and compared with the host build identity before any guest mutation. `limactl`
is executed as the workstation owner, not root, and must be version 1.0 or
newer. The Ubuntu 24.04 minimal cloud image is pinned to a dated release with per-architecture
digests. Host state stores the exact Linux guest config, instance name, artifact
identity, and fixed guest paths, so uninstall does not trust current flags. The
guest mounts only the selected shared tree at a guest-only path; the host home,
Docker socket, and arbitrary host paths are not mounted. Before reusing an
instance, the host inspects Lima's effective configuration and rejects an
instance whose architecture differs or that has any mount other than one
writable shared-tree mount. Before guest lifecycle commands it probes
passwordless sudo inside the guest with `sudo -n true`. `enter` and
`review` accept only paths inside the selected shared tree. Install and update
verify the guest binary digest and build identity after activation.

The guest does not attempt to own or ACL the macOS tree. Linux ACL operations
are not portable to VirtioFS: `chgrp`, `setfacl`, and setgid inheritance fail or
would mutate the macOS metadata. In `shared_mode=mounted`, the guest adopts the
UID reported for the mounted tree as the AI account UID, leaves the synthetic
guest owner's home at `0700`, and mounts the shared tree only through a
root-managed alias after the sealed runtime is installed. If VirtioFS reports
the tree as root-owned, the alias uses `bindfs` in mirror-only mode to present
the tree as owned by the AI account and forces its group; `bindfs` is mounted as
root, suppresses `chown`/`chgrp` forwarding, and creates new files as the
mounter, so no ownership change is sent to macOS. FUSE also disables
setuid/setgid effects and device files by default. Verification requires the AI account to reach the alias read-write but
not the direct mount path. This keeps vendor installers from touching the
project tree while preserving the VM boundary. The VM path is still experimental
because the controlled outbound proxy has not been verified on real macOS hosts;
a host-local gateway bound only to loopback is not reachable from the guest
without an explicit VM-reachable bind or proxy.

`sandboxctl config generate` separates upstream credentials from installer
credentials. The original provider key is written only into the generated
LiteLLM config (mode `0600`), while Claude, Kimi, Pi, OpenCode, and Codex
configs point at the LiteLLM gateway and read a separate gateway key from
`~/.secrets/env`. Codex is generated with `wire_api = "responses"` and its
reserved built-in provider names are rejected; the generated bundle contains no
original key in installer configs or in `secrets.env.example`.

`doctor --fix --yes` is the only command that installs host prerequisites. On
Linux it runs the apt package step; on macOS it installs Lima with Homebrew when
`limactl` is missing. UTM alone does not satisfy the automated VM lifecycle.
Homebrew itself is never installed automatically because its official installer
is an interactive vendor script requiring sudo.

The atomic state writer rejects symlinks throughout the destination chain,
group/other-writable and setgid components, and unexpected owners. Directory
`fsync` ignores only `EINVAL`/`ENOTSUP` for filesystems such as APFS; other I/O
errors fail. The macOS fallback is unit-tested by error classification but still
requires an on-host APFS test. Safe regular-file opens use `O_NOFOLLOW` and
nonblocking opens; review keeps the validated descriptor open until Bubblewrap
has consumed it, so replacing the path cannot redirect the review input.
Configuration validation rejects traversal, unclean paths, overlapping trees,
root accounts, unknown JSON fields, and unsupported CLIs. Mutating install uses
platform-specific safe roots for state and other system paths.

## Residual risk

The shared tree is fully mutable by the agent. Project hooks, tasks, scripts,
and existing credentials in that tree remain untrusted. Review verdicts are
advisory and do not make code safe to execute. Vendor installers remain trusted
inputs unless a future release supports verified mirrors or pinning.

Linux UID filtering is best-effort because it shares the host kernel and network
namespace. Native macOS relies on deprecated Seatbelt behavior, applies network
policy per execution, and has no pf/launchd service; it cannot claim Linux
parity. The Lima VM backend is the intended strict path. Its mounted shared-tree
flow avoids unsupported POSIX ACL changes, but UID alignment on real VirtioFS
and the controlled proxy still need real-host verification. The guest artifact,
guest config, and host state are integrity checked; vendor installers inside the
guest retain the same trust limits as the Linux backend.

The Linux implementation has not yet been exercised end-to-end on a clean
Ubuntu 22.04/24.04 host. Vendor installers, ACL behavior on the owner's
filesystem, systemd ordering, and AppArmor profile loading remain integration
risks until those runs are recorded.
