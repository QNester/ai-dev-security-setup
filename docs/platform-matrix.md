# Platform matrix

| Capability | Linux native | macOS native | macOS VM |
| --- | --- | --- | --- |
| Supported targets | Ubuntu/Debian, amd64/arm64 | macOS 13–15, amd64/arm64 | macOS 13–15, amd64/arm64 |
| Accounts | `useradd`, `usermod`, `passwd` | `sysadminctl`, `dscl`, `dseditgroup` | Linux account backend in guest |
| Shared access | `setfacl`, bind alias, fstab | `chmod +a/-a`, execute-only traversal, SBPL | virtiofs/9p mount, UID alignment, bind or bindfs alias; no Linux ACLs on macOS |
| Sandbox | Bubblewrap namespaces | deprecated `sandbox-exec` Seatbelt | Bubblewrap in Linux guest |
| User namespaces | unrestricted on 22.04; targeted AppArmor 4 profile on 24.04+ | N/A | Linux guest policy |
| Network | UID nftables, configured DNS | SBPL profile-only; pf deferred | Linux guest rules; controlled proxy pending |
| Services | systemd | per-execution Seatbelt; launchd deferred | systemd in guest |
| Review | validated fd, `ro-bind-data` | root-owned staging and SBPL | Linux review backend |
| Isolation claim | host-level, best-effort network | reduced, best-effort | preferred strict mode |
| Current status | Lifecycle and fd-based review implemented; real read-only probes; Ubuntu VM runs pending | Native lifecycle and staged review implemented best-effort; pf/launchd deferred | Experimental Lima lifecycle implemented: pinned Ubuntu 24.04 minimal image, Lima 1.0+ and artifact architecture/version/digest checks, guest install/update/uninstall, VM enter/review, state-driven cleanup, and `shared_mode=mounted` (guest AI UID aligned to the VirtioFS owner; UID-mapped `bindfs` alias when the mount is root-owned; no `chgrp`/`setfacl` on the macOS tree); real host/proxy runs pending |

`--backend auto` selects Bubblewrap on Linux and VM on macOS. Selecting
`--backend native` on macOS explicitly accepts reduced isolation. Absence of a
VM provider is a doctor failure in auto/VM mode, not a reason to silently fall
back to native Seatbelt.

Linux native now mutates the host and implements descriptor-based review; both
still need Ubuntu 22.04/24.04 VM runs. macOS native implements a best-effort
lifecycle and staged Seatbelt review. The macOS VM backend now runs a
version-matched Linux artifact inside a disposable Lima guest, proxies lifecycle
and interactive commands, and records both host and guest state. Its writable
shared-tree permission mapping and controlled proxy still need real macOS
verification. Integration targets listed above are requirements, not a claim of
tested support today.

Pi 1.0 (`pi.dev`) is installed with its managed installer and a sealed Node.js
24 runtime; sandbox launches disable Pi's version check and telemetry. Codex CLI
is installed with its standalone installer in non-interactive mode; the sealed
runtime keeps `.codex/packages` but excludes `.codex/auth.json`. The Linux guest
receives the same runtime policy.

Lima is the default and only provider with an automated VM lifecycle. UTM remains
a manual alternative and does not satisfy `doctor --backend vm`. Docker and
Podman are not selected by `--backend auto` and are deferred as explicit,
separately validated providers; see
[ADR 0004](adr/0004-container-providers-deferred-to-phase-5.md).
