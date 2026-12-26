---
layout: default
title: Home
---

# Gravity Linux Encryption and Optimization for M4 Mac Mini

> **Hardware scope:** The M4 Mac Mini is the only hardware tested for this
> repository. Procedures for other Apple Silicon models are unverified and
> must be validated independently before use.

> **Independent community project:** Not affiliated with or endorsed by
> Gravity Linux or Asahi Linux.

LUKS2 encryption of dual-boot and single-boot Gravity Linux installation,
DFU recovery of MacOS from a connected Mac running Linux, and ML/LLM
optimizations. Choose your scenario below.


## What's Here

| Resource | Description |
|---|---|
| **Playbooks** (repo: `playbooks/`) | guides: "Gravity LUKS encryption during install or post-install (single-boot or dual-boot), MacOS DFU recovery from connected Linux, ML/GPU optimization" |
| **GravityInstaller-LUKS** (repo: `tools/gravity-installer-luks.py`) | Standalone image-path tool — not used by active playbooks |
| **GravityLocker** (repo: `tools/gravity-locker.py`) | Post-install, in-place encryption of an existing install — **development status: rehearsal pending** |
| **Documentation** (repo: `docs/`) | Detailed technical runbooks and specifications |

## Quick Start

Choose your path (links go to the GitHub repository):

- **Dual-boot in-memory encryption during Gravity install** → `playbooks/10-encrypted-dual-boot-in-memory.md` *(requires an already-bootable RAM environment; implementation pending)*
- **Single-boot in-memory encryption during Gravity install (replaces macOS)** → `playbooks/20-encrypted-single-boot-in-memory.md` *(implementation pending)*
- **Post-install encryption of existing Gravity Linux** → `playbooks/30-encrypted-post-install.md` *(GravityLocker; rehearsal pending)*
- **Recover when macOS is no longer installed or bootable** → `playbooks/40-recovery.md`
- **Optimize ML/LLM performance** → `playbooks/100-optimize-ml-llm.md`

Playbooks 10 and 20 compare current Swift rough equivalents with the
Python/recoveryOS frontend lane. Neither is validated for encrypted
installation; macOS and 1TR require an external `cryptsetup` provider. The
active playbooks do not use a prebuilt-image workflow.

## Tools

### gravity-installer-luks.py

Image-path encryption tool. Builds LUKS2-encrypted root images on Linux (VM), which are then
raw-written from macOS. This standalone tool is not used by active playbooks.
Features:

- LUKS2 with aes-xts-plain64, argon2id, sha512
- 4Kn sector size auto-detection
- Recovery key enrolment + dual header backup
- KDF policy: benchmark default + floor guard + aggressive opt-in
- 12-point verification gate (V1-V12)
- All cmdline sources kept consistent (BLS, kernel/cmdline, default/grub)

### gravity-locker.py

> **Development status: rehearsal pending.** Mock-based unit tests are not
> loopback, VM, or M4 hardware validation. Do not use on real hardware until
> rehearsals are green and explicit go/no-go is given.

Post-install, in-place encryption tool. Converts an existing plaintext Gravity
Linux install to full disk encryption without reinstalling. Features:

- 13-stage state machine with resume support
- RAM-rescue boot entry (no second Mac needed)
- Journaled `cryptsetup reencrypt` with `--resume-only`
- Safety gates G1-G12 (self-target refusal, PARTUUID verification, firmware protection)
- Boot tripwire (detection, not prevention)
- Shares code with gravity-installer-luks.py — same crypto, same verify gate

Specification and operator path: `docs/gravity-locker-spec.md` and
`playbooks/30-encrypted-post-install.md`.

## Documentation

| Document | Description |
|---|---|
| [Automation status](automation-status.md) | Current scriptability, implementation progress, and remaining work by playbook |
| [M4M1n1_disk_repartition_encryption.md](M4M1n1_disk_repartition_encryption.md) | Repartition/LUKS runbook with CLI-level detail |
| [luks-image-preparation.md](luks-image-preparation.md) | Image-path reference; not used by active playbooks |
| [gravity-locker-spec.md](gravity-locker-spec.md) | In-place encryption specification and safety gates |

## The Three Facts That Shape Everything

1. **Boot always starts internal.** The Apple Silicon boot picker enumerates internal
   containers only; a Linux install boots via an internal APFS stub container (`AF0A`),
   then the ESP (`ef00`), then a plaintext `/boot`, then the encrypted root.

2. **Apple-firmware partitions are untouchable.** `Apple_APFS_ISC` (`AF0B`) and
   `Apple_APFS_Recovery` (`AF0C`) must never be deleted, resized, or renumbered;
   Recovery survives a deleted macOS and is the anchor for any rescue.

3. **The two OSes have limited interoperability.** macOS does not natively read ext4/LUKS;
   mainline Linux does not natively write APFS and cannot read FileVault. Dual-boot
   coexistence is a layout discipline, not an interop feature.

## Provenance

Boot configuration logic is adapted from [AsahiLocker](https://github.com/doug445/AsahiLocker)
(MIT License, Copyright (c) 2026 William MacKinnon). See `CREDITS.md`{% if site.repository %}
([view on GitHub](https://github.com/{{ site.repository }}/blob/HEAD/CREDITS.md)){% endif %}
for full attribution and third-party license details.

## License

Original content is provided under the MIT License — see `LICENSE`{% if site.repository %}
([view on GitHub](https://github.com/{{ site.repository }}/blob/HEAD/LICENSE)){% endif %}.
Third-party code, submodules, and adapted material retain their own licenses —
see `CREDITS.md` and the `licenses/` directory in the repository root
for applicable notices.

---

**[Gravity Linux](https://gravitylinux.org)** · **[Asahi Linux](https://asahilinux.org)**
