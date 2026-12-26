# Gravity Linux Encryption and Optimization for M4 Mac Mini

> **Hardware scope:** The M4 Mac Mini is the only hardware tested for this
> repository. Procedures for other Apple Silicon models are unverified and
> must be validated independently before use.

> **Experimental — Work in Progress:** This repository is under active development.
> Tools and playbooks may be incomplete or untested on your hardware. Review the
> safety gates, keep verified backups, and do not attempt real-disk operations
> without explicit review and approval.

> **Independent community project:** Not affiliated with or endorsed by
> Gravity Linux or Asahi Linux.

LUKS2 encryption of dual-boot and single-boot Gravity Linux installation,
DFU recovery of MacOS from a connected Mac running Linux, and ML/LLM
optimizations.

This repository provides playbooks, tools, and mock-based tests for those
workflows on the M4 Mac Mini. Passing unit tests are not hardware validation.

**Playbook 10** covers dual-boot encryption during installation from RAM
Linux, and **playbook 20** covers the single-boot equivalent. **Playbook 30**
covers post-install encryption, **playbook 40** covers recovery when macOS is
no longer installed or bootable, and **playbook 100** covers optimization.

Playbooks 10 and 20 compare current Swift rough equivalents with the
Python/recoveryOS frontend lane. Neither frontend is validated for encrypted
installation; macOS and 1TR require an external `cryptsetup` provider. The
active playbooks do not use a prebuilt-image workflow.

## Contents

| Path | Purpose |
|---|---|
| `playbooks/10-encrypted-dual-boot-in-memory.md` | Dual-boot encryption during installation: LUKS2 before the root copy from already-bootable RAM Linux; implementation pending |
| `playbooks/20-encrypted-single-boot-in-memory.md` | Single-boot encryption during installation replacing macOS: LUKS2 before the root copy from RAM Linux; implementation pending |
| `playbooks/30-encrypted-post-install.md` | Post-install GravityLocker: AsahiLocker-style in-place encryption of an existing plaintext Gravity installation; rehearsal pending |
| `playbooks/40-recovery.md` | **T2 to M4 DFU Recovery**: recover macOS when it is no longer installed or bootable with a Linux-hosted DFU restore — no second Mac running macOS needed |
| `playbooks/100-optimize-ml-llm.md` | Post-install optimization for a completed M4 Gravity installation: Vulkan 1.4/gaming, llama.cpp, MLX-on-Linux, memory/power tuning |
| `docs/automation-status.md` | Current scriptability, implementation progress, and remaining automation work for each playbook |
| `docs/M4M1n1_disk_repartition_encryption.md` | Repartition/LUKS runbook with CLI-level detail and installer integration research |
| `docs/gravity-locker-spec.md` | Specification and safety gates for in-place encryption of an existing Gravity installation |
| `pr/installer/` | Patch series for the MIT-licensed Python installer at `6420623`; not a patch series for the current Swift installer |
| `src/` | Shared LUKS and boot-configuration library used by the tools |
| `tools/` | In-place encryption and installation helpers; standalone image-production tools are not used by active playbooks, and hardware validation remains pending |
| `tests/` | Mock-based unit tests; passing tests are not hardware validation |
| `licenses/` | License notices for directly adapted third-party code |

Dependency source checkouts are not included in this public snapshot; see
`CREDITS.md` for upstream pins and license notes.

## The three facts that shape everything

1. **Boot always starts internal.** The Apple Silicon boot picker enumerates internal
   containers only; a Linux install boots via an internal APFS stub container
   (`AF0A`), then the ESP (`ef00`), then a plaintext `/boot`, then the encrypted root.
2. **Apple-firmware partitions are untouchable.** `Apple_APFS_ISC` (`AF0B`) and
   `Apple_APFS_Recovery` (`AF0C`) must never be deleted, resized, or renumbered;
   Recovery survives a deleted macOS and is the anchor for any rescue.
3. **The two OSes are mutually opaque.** macOS cannot read ext4/LUKS; Linux cannot
   write APFS and cannot read FileVault. Dual-boot coexistence is a layout discipline
   (correct type codes, never touching the other OS's partitions), not an interop feature.

## Reading order for a new machine

- Want dual-boot encryption during installation from RAM Linux →
  `playbooks/10-encrypted-dual-boot-in-memory.md` *(requires an already-bootable RAM environment; implementation pending)*
- Want single-boot encryption during installation from RAM Linux, replacing
  macOS → `playbooks/20-encrypted-single-boot-in-memory.md` *(implementation pending)*
- Already have a plaintext Gravity installation and want post-install
  encryption → `playbooks/30-encrypted-post-install.md` and
  `docs/gravity-locker-spec.md` *(rehearsal pending)*
- macOS is no longer installed or bootable →
  `playbooks/40-recovery.md` (**T2 to M4 DFU Recovery**)
- Installation is complete and ML/LLM inference is too slow or on CPU →
  `playbooks/100-optimize-ml-llm.md`

See `docs/automation-status.md` for current automation coverage and the work
remaining for each playbook.

## License and credits

Original project content is provided under the MIT License; see `LICENSE`.
Third-party code, installer patches, and external dependencies retain their
own terms. See `CREDITS.md` for exact upstream pins and `licenses/` for the
full notices covering code directly adapted into this repository.

In particular, `pr/installer/` targets the MIT-licensed Python installer at
`6420623`, while the current GPL-2.0-only Swift installer is maintained
upstream in [GravityLinux/installer](https://github.com/GravityLinux/installer)
at `9ec73a8`; it is not vendored in this public snapshot. These are distinct
codebases and license scopes.
