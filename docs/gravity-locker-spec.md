---
layout: default
title: "GravityLocker — in-place full encryption for an existing Gravity Linux install (M4)"
---

# GravityLocker — in-place full encryption for an existing Gravity Linux install (M4)

> **Hardware scope:** The M4 Mac Mini is the only hardware tested for this
> repository. Procedures for other Apple Silicon models are unverified and
> must be validated independently before use.

Status: spec for implementation. Playbooks 10 and 20 cover encryption during
Gravity installation through dual-boot and single-boot in-memory paths.
GravityLocker is the post-install path in playbook 30: it converts an existing
plaintext Gravity install without reinstalling.

Provenance: sequence and safety patterns adapted from AsahiLocker
(MIT, William MacKinnon 2026). Full notices and exact dependency pins are
in `CREDITS.md` and `licenses/AsahiLocker-MIT.txt`; USB/HID driver guidance
also credits asahi-scripts PR #79 in `licenses/Asahi-scripts-MIT.txt`.
Boot-config machinery reuses the WP1-WP3 helpers in src/luks.py /
tools/gravity-installer-luks.py (rd.luks.name pinning, cmdline-source updaters,
dracut conf renderer, idempotent UUID-matched merges, .pre-luks backups).

## 1. Scope

- Encrypt in place: btrfs root + swap (if present) with LUKS2.
- /boot and ESP remain plaintext (AsahiLocker's audited posture); encrypted
  /boot is unsupported because of GRUB argon2id cost and the missing
  arm64-efi module.
- Include a boot tripwire (user ruling): baseline hashes of boot-
  critical files, verified at boot/shutdown, with re-baselining after
  legitimate kernel updates.
- Target: Gravity Linux on the M4 Mac Mini. Board, disk,
  and identifiers are deduced at runtime — no hardcoded hardware,
  hostnames, sizes, or model identifiers anywhere in the tool.
- Non-goals: encryption during installation (use playbooks 10 and 20),
  non-Gravity layouts, non-btrfs roots, encrypted /boot. Playbook 30 is the
  operator path for this post-install conversion.

## 2. Environment assumptions (verify in preflight)

- cryptsetup >= 2.6 (journaled reencrypt, --resume-only).
- Root filesystem btrfs; root selection via BLS entries in /boot +
  crypttab/initramfs in the root image.
- Stage-1 boot object (graviton Mach-O) lives in the stub APFS volume
  group registered via kmutil; boot registration is LUKS-agnostic and
  is NOT changed by this tool.
- Apple NVMe is 4Kn: use 4096-byte LUKS2 sectors when btrfs sectorsize
  allows.
- Fedora-style userland: dracut, BLS entries, grubby/kernel-install.

## 3. Offline environment — RAM-rescue boot entry

Root must be offline for reencrypt; a VM cannot raw-access the internal
NVMe, so the offline environment runs on the M4 itself:

- Build a rescue initramfs (cryptsetup, btrfs-progs, shell, keyboard
  drivers per the WP3 audited pin list) into the installed system's own
  boot entries, modeled on AsahiLocker bin/ram-rescue.sh.
- Boot it on demand; it runs entirely from RAM with the root device
  unmounted. No staging partition, no second Mac.
- Locate the root device by GPT PARTITION UUID plus size + type — never
  by filesystem UUID (the fs UUID disappears when the LUKS header is
  written) and never by partition order.
- Keep the rescue entry after conversion as a recovery environment;
  removal only by explicit later decision.

## 4. Conversion sequence (each stage gated; state file enables resume)

0. Preflight (online): platform/board deduction, cryptsetup version,
   btrfs root, space budget (root >= 256 MiB free; /boot >= 16 MiB
   header backup + one extra initramfs; script dir >= 32 MiB; shrink
   may need up to 1 GiB chunk move), power-loss warning (desktop: UPS
   advised), off-machine passphrase recording reminder, IN-USE marker,
   typed confirmation.
1. Build and verify the RAM-rescue boot entry; reboot into it.
2. In rescue: re-verify target by PARTUUID + size + type; typed
   identifier twice + YES; self-target refusal (never the device
   hosting the running environment); re-list devices.
3. Shrink btrfs ~32 MiB; verify.
4. cryptsetup reencrypt --encrypt: LUKS2, 4Kn sectors when allowed,
   argon2id benchmark default with floor guard (never weaker than
   cryptsetup default, never pbkdf2; opt-in aggressive flag), sha512.
   Journaled; on rerun detect the journal and --resume-only.
5. Verify: luksDump header sane, btrfs UUID preserved, mapper opens as
   /dev/mapper/gravity with the passphrase.
6. Resize btrfs back to the full device.
7. Recovery key in its own keyslot; dual header backup (/boot + rescue
   dir); produce the off-machine recovery bundle (AsahiLocker
   save-luks-recovery-bundle pattern).
8. Boot config rewrite, reusing WP1-WP3 helpers: crypttab; fstab
   (mapper name, no stale btrfs UUID); every BLS entry
   (rd.luks.uuid + rd.luks.name=<UUID>=gravity, root=/dev/mapper/
   gravity); /etc/kernel/cmdline; /etc/default/grub; dracut conf;
   rebuild ALL initramfs in place (dracut --force — never delete old
   images); SELinux relabel via setfiles with label read-back (a
   restorecon no-op must be detected as failure).
9. Swap: if a swap partition exists, encrypt it with plain dm-crypt
   (cryptsetup plainOpen, no LUKS header). Each boot reads a fresh
   random key from /dev/urandom — hibernation is NOT supported.
   Crypttab entry uses PARTUUID with plain,swap,cipher=aes-xts-plain64,
   size=512 options. A fresh random key cannot unlock an existing LUKS
   keyslot, so the earlier LUKS-based approach was invalid.
10. Boot tripwire: baseline SHA-256 of boot-critical files (kernel,
    initramfs images, BLS entries, ESP boot files/grub.cfg, dracut
    conf, crypttab, fstab) stored inside the encrypted root; systemd
    check at boot/shutdown. Re-baseline via a kernel-install hook
    after legitimate updates. Mode configurable via --tripwire-mode
    {warn,block} (default warn): warn prints alert and exits 0;
    block exits 1 on mismatch (systemd service shows as failed,
    system still boots). Documented limit: detection, not prevention
    — no hardware root of trust for these files on Apple Silicon;
    Apple-signed earlier stages are already protected.
11. 12-point gate (align with WP7 when it lands; share one
    implementation): V1 crypttab UUID; V2 fstab mapper, no stale fs
    UUID; V3 /etc/default/grub; V4 /etc/kernel/cmdline; V5 every BLS
    entry; V6 GRUB config + ESP chainload stub intact; V7 initramfs
    images exist > 5 MB; V8 header backup exists; V9 dracut conf has
    crypt module; V10 mapper active; V11 every initramfs carries
    dm-crypt; V12 every initramfs carries a keyboard driver. Auto-
    repair only where safe; otherwise fail closed.
12. Reboot into the converted system; first-boot verification
    (redacted outputs per the privacy protocol); prove several reboots
    before declaring success; clear the IN-USE marker last.

## 5. Safety gates (testable; all mandatory)

- G1 Self-target refusal; IN-USE marking before any mutation.
- G2 Target identified by PARTUUID + size + type; typed identifier
  twice + uppercase YES; re-list between operations.
- G3 Firmware partitions never touched (Apple_APFS_ISC, 
  Apple_APFS_Recovery, APFS stub).
- G4 Root verified offline before any reencrypt command.
- G5 Space preflight passes before any mutation.
- G6 Passphrase recorded off-machine and header backup verified before
  the first reboot into the converted system.
- G7 Typed confirmation before each destructive stage.
- G8 Audit-hardened input handling: closed stdin cannot loop, unknown
  options never default to "install", --help never executes.
- G9 Old initramfs images are never deleted; .pre-luks backups are
  written once and never clobbered.
- G10 SELinux relabel verified by label read-back, not exit code.
- G11 The 12-point gate must pass before rebooting into the converted
  system.
- G12 Real-disk use only after loopback + VM dress rehearsal is green
  AND explicit user go/no-go. All diagnostic output passes through the
  redaction filter; no hostnames, sizes, static IPs, or model
  identifiers in committed logs.

## 6. Failure handling and resume

- Journaled reencrypt with --resume-only on rerun; stage state file
  (rescue dir + /boot) makes every stage idempotent; safe rerun after
  interruption at any point.
- Stale mapper handling: keep/reuse, never blindly remove.
- Power loss during reencrypt: journal recovers; document the recovery
  procedure in the runbook.
- Failure before gate: system remains bootable via the untouched old
  initramfs/images and the RAM-rescue entry.

## 7. Test plan

- Loopback-device tests, no hardware: mock-based acceptance tests
  covering the AsahiLocker audit cases (closed-stdin loop, unknown
  option, self-target, duplicate-UUID stop, stale mapper after umount,
  relabel no-op detection, UTF-8 locale path order) plus resume from
  journal at every stage and idempotent full reruns.
- VM dress rehearsal on a disposable Gravity image (same-arch aarch64).
- Real disk only per G12.

## 8. Proposed work packages (implementation in parallel
with WP4-WP7; share code in src/luks.py to avoid divergence)

- GL-0: repo layout (tools/gravity-locker/ + shared src/luks.py
  helpers), state machine skeleton, mock test harness.
- GL-1: preflight + safety gates G1-G5, G8 with tests.
- GL-2: RAM-rescue boot entry builder.
- GL-3: reencrypt engine + journal resume + stage state.
- GL-4: boot config wiring (reuse WP1-WP3) + initramfs rebuild +
  relabel verification. Depends on WP1-WP3 (landed).
- GL-5: recovery key + dual header backup + off-machine bundle +
  swap. Align with WP5 so image and in-place paths share code.
- GL-6: boot tripwire + kernel-update re-baseline hook.
- GL-7: 12-point gate + dress-rehearsal script. Align with WP7.

## 9. Open decisions to settle in rehearsal

- /etc/kernel/cmdline: create if absent (AsahiLocker behavior) vs
  skip with warning (WP1-WP3 image-tool behavior, B decision 2).
- Mixed rd.luks.uuid / rd.luks.name forms (B decision 1) must be
  proven at first boot — emergency shell means mapper mismatch.
- grub2-mkconfig regeneration: opt-in only (B decision 4).
- Whether RAM-rescue stays permanently (default yes).

## 10. Settled decisions

- Tripwire mode: configurable via --tripwire-mode {warn,block},
  default warn. Block mode exits 1 on mismatch (systemd service
  failure, system still boots). Initramfs-level blocking deferred
  until rebaseline hook is proven across real kernel updates.
  (User-approved.)
- Hibernation: NOT supported. Swap uses plain dm-crypt with a fresh
  random key from /dev/urandom each boot. A persistent swap keyfile
  inside the encrypted root was rejected — it undermines the purpose
  of encrypting swap. (User-approved.)

