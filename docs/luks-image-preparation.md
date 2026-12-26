---
layout: default
title: "LUKS2 image preparation and migration"
---

# LUKS2 image preparation and migration

> **Hardware scope:** The M4 Mac Mini is the only hardware tested for this
> repository. Procedures for other Apple Silicon models are unverified and
> must be validated independently before use.

## Architecture

Gravity's macOS installer can raw-write an encrypted image, but macOS cannot create or activate Linux dm-crypt devices. Encryption therefore runs on Linux before the macOS installation stage or during a post-install migration.

```text
Linux image preparation
  cryptsetup luksFormat/open
  copy root filesystem into /dev/mapper/gravity
  write /etc/crypttab and /etc/fstab
  generate dracut initramfs and BLS entries
              |
              v
macOS installer
  validate template metadata
  create the Linux LUKS GPT partition
  raw-write the encrypted image
              |
              v
Apple Silicon boot
  APFS stub -> ESP -> plaintext /boot -> initramfs
  -> cryptsetup -> /dev/mapper/gravity -> Btrfs root
```

The LUKS root is a bare GPT partition, not a volume inside an APFS container. The small Gravity APFS boot stub, ESP, and `/boot` remain plaintext and separate.

## Fedora 44 behavior followed

The implementation follows these Fedora 44 sources:

- Anaconda 44.35 creates storage before mounting the payload, writes storage configuration afterward, collects boot arguments, and recreates initramfs last.
- Blivet 3.13.0 defaults to LUKS2, `aes-xts-plain64`, and a 512-bit key for XTS. It emits `rd.luks.uuid=luks-<UUID>` and writes crypttab entries from the storage device model.
- Anaconda adds `x-initrd.attach` for a LUKS ancestor of the root filesystem and enables discard handling for new encrypted devices.
- dracut-ng 102 consumes `rd.luks.uuid`, includes `/etc/crypttab` in the initramfs, and activates the mapped root before mounting it.

The tool uses `discard,x-initrd.attach` for the root crypttab entry. It writes configuration before running `depmod` and `dracut`, matching Anaconda's ordering.

## Requirements

Run `tools/gravity-installer-luks.py` as root on a Linux host with:

- `cryptsetup`;
- `losetup`, `mount`, `umount`, `dd`, `chroot`, `findmnt`, `lsblk`, `blockdev`, and `wipefs` from util-linux;
- `rsync`, `btrfs`, and `mkfs.btrfs` for migration;
- a Fedora 44 target userland containing `dracut`, kernel modules, and the boot files being modified.

The tool refuses to run on macOS. The macOS installer only consumes the resulting image and manifest.

## Passphrase handling

Omit `--key-file` to enter and confirm a passphrase interactively, or provide a file readable only by its owner:

```bash
sudo install -m 0600 /dev/null /root/gravity-luks.key
sudo nano /root/gravity-luks.key
```

Passphrases are sent to `cryptsetup` over standard input, not in command arguments or logs. The tool does not print them. Manifest files contain UUIDs and hashes, not passphrases.

Record the passphrase off-machine. LUKS has no escrow or recovery mechanism. Do not publish an image with a shared default passphrase; build per-install images or require passphrase rotation before the machine is used.

## Build an encrypted root image

```bash
sudo python3 tools/gravity-installer-luks.py create-image \
  --source rootfs.img \
  --boot-image boot.img \
  --output rootfs-luks.img \
  --mapper gravity \
  --key-file /root/gravity-luks.key \
  --manifest rootfs-luks.json
```

`--boot-image` is optional when the root image already contains `/boot`. When supplied, that boot image is modified in place so its BLS entries and initramfs match the encrypted root. The source root image is not modified. Output images and manifests must not already exist.

The tool:

1. Allocates an output image large enough for the source plus LUKS metadata, aligned to 4 MiB.
2. Associates the output with a loop device and creates LUKS2 using `aes-xts-plain64`, a 512-bit key, and Argon2id.
3. Opens the mapping and copies the source filesystem image into it.
4. Mounts the encrypted root and optional boot image.
5. Writes `/etc/crypttab` and updates root/subvolume entries in `/etc/fstab`.
6. Runs `depmod` and `dracut -N --persistent-policy by-uuid` for each kernel.
7. Updates BLS entries with `root=/dev/mapper/gravity`, `rd.luks.uuid=luks-<UUID>`, and the new initramfs name.
8. Unmounts, closes, detaches, and writes a SHA-256 manifest without the passphrase.

Separate data filesystems and swap are rejected rather than silently left unencrypted. Root and `/home` Btrfs subvolumes are supported.

## Installer template

Transfer the manifest's mapper, UUID, and options into the OS template together with the encrypted image and its checksum:

```json
{
  "name": "Root",
  "type": "luks",
  "size": "76GB",
  "expand": true,
  "image": "rootfs-luks.img",
  "luks": {
    "mapper": "gravity",
    "uuid": "12345678-1234-5678-1234-567812345678",
    "crypttab_options": ["discard", "x-initrd.attach"]
  }
}
```

`OSInstaller` validates this metadata before creating partitions. LUKS partitions require a prebuilt image and reject `format`, `source`, `copy_firmware`, and `copy_installer_data`, because those operations require mounting the partition on macOS.

macOS cannot read the LUKS header to independently compare its UUID with the template. Generate and distribute the image, manifest, template, and image checksum as one trusted release unit.

## Migrate an installed system

Identify the target with `lsblk` and `wipefs --noheadings --output TYPE <device>`. Replace the example device only after confirming it is the intended empty Linux partition:

```bash
sudo python3 tools/gravity-installer-luks.py migrate \
  --target-device /dev/nvme0n1pX \
  --mapper gravity \
  --key-file /root/gravity-luks.key
```

The target must be a block device, unmounted, different from the current root, large enough, and free of existing filesystem signatures. The command refuses APFS, existing filesystems, partition tables, and ambiguous targets.

Migration creates and formats the LUKS target, copies the running root with `rsync`, preserves supported root/home Btrfs subvolumes, writes configuration, and generates new initramfs files and `*-luks.conf` BLS entries. It does not overwrite the original BLS entries, select a new default, delete the old root, or reclaim space.

Boot the new entry explicitly and verify it several times before any cleanup:

```bash
cat /proc/cmdline
findmnt /
sudo cryptsetup status gravity
sudo btrfs filesystem show /
sudo fstrim /
```

`cat /proc/cmdline` should show `root=/dev/mapper/<mapper>`,
`rd.luks.uuid=luks-<UUID>`, and `rd.luks.name=<UUID>=<mapper>`; if the boot
drops to an emergency shell, the mapper name at boot did not match fstab.

Keep the original root and boot entries until the encrypted path is proven. Reclaiming the old root is a separate, manual operation.

## Boot cmdline sources and initramfs hardening

Every cmdline source is kept consistent, not just BLS entries, so a future
kernel update or `grub2-mkconfig` run cannot silently drop the LUKS args:

- **BLS entries** (`/boot/loader/entries/*.conf`): `root=/dev/mapper/<mapper>`,
  `rd.luks.uuid=luks-<UUID>`, and `rd.luks.name=<UUID>=<mapper>`.
- **`/etc/kernel/cmdline`** (kernel-install source of truth): same pinning
  when the file is present; skipped with a warning when absent.
- **`/etc/default/grub`**: every present `GRUB_CMDLINE_LINUX` /
  `GRUB_CMDLINE_LINUX_DEFAULT` variable is updated (`GRUB_CMDLINE_LINUX` on
  Fedora and `GRUB_CMDLINE_LINUX_DEFAULT` on Fedora Asahi Remix); when no variable exists,
  `GRUB_CMDLINE_LINUX` is appended with the pinned LUKS args. Skipped with a
  warning when the file is absent.

Matching is by container UUID: `rd.luks.*` words about our container are
replaced with the pinned pair, while words about other containers and all
other words are preserved, so multi-install cmdlines keep working. All
updates are idempotent — a re-run changes nothing — and each modified file's
original is saved once as `<file>.pre-luks` (never clobbered).

Initramfs hardening: `/etc/dracut.conf.d/gravity-luks.conf` is written
BEFORE initramfs generation and pins:

```text
add_dracutmodules+=" crypt dm btrfs "
add_drivers+=" dm-crypt dwc3-apple reset-apple-cio thunderbolt_apple sn201202x "
```

Since kernel 7.2 the Apple device trees link every USB-C port to a
Thunderbolt node, so without these drivers an external keyboard is dead at
the LUKS passphrase prompt (a "hung" boot is usually a waiting prompt).
`add_drivers` only warns when a name is builtin or absent, so the pins are
safe on any kernel. Mac mini caveat: Bluetooth keyboards cannot type at the
prompt — have a USB keyboard ready for first boot. Verify with
`lsinitrd <image> | grep -E 'hid|crypt'` during the dress rehearsal.

## Provenance

The cmdline-merge, GRUB/cmdline-source, backup, dracut-conf, sector-size,
room-preflight, recovery-key, header-backup, KDF-policy, and verify-gate
logic is adapted from **AsahiLocker**
(https://github.com/doug445/AsahiLocker, commit `0407d7b`), MIT License,
Copyright (c) 2026 William MacKinnon. Borrowed logic, per user decision:

- idempotent LUKS argument merging matched by container UUID
  (multi-install safe), for BLS entries, `/etc/kernel/cmdline`, and
  `/etc/default/grub`;
- `GRUB_CMDLINE_LINUX` / `GRUB_CMDLINE_LINUX_DEFAULT` handling for both
  Fedora variants;
- `.pre-luks` originals backups (saved once, never clobbered);
- dracut module/driver pins (USB driver list from asahi-scripts PR #79);
- sector size auto/pinned resolution with filesystem sector detection;
- room preflight constants and before-mutation checking;
- 256-bit recovery key generation (64 hex chars, no trailing newline) and
  keyslot enrolment with matching KDF hardening;
- dual header backup with stale-file removal and UUID verification;
- KDF floor constants (1 GiB x9), stock benchmark guard (lowest work wins,
  3 samples), aggressive profile (4 GiB x10), never-pbkdf2 rule;
- 12-point verification gate (V1-V12) from docs/INTERNALS.md.

Their bash scripts remain reference-only; the RAM-rescue idea stays parked.
The same notice appears in the file headers of `src/luks.py`,
`tools/gravity-installer-luks.py`, and `tests/test_luks.py`.

## Validation status

Unit tests mock all block-device, mount, and chroot operations. They cover template validation, passphrase handling, configuration rewriting, command ordering, image sizing, migration target refusal, cleanup retries, cmdline-source merging (including multi-install preservation and idempotency), dracut conf pinning, and backup creation. A successful test run is not a substitute for building an image and proving both boot paths on the M4.

## WP4: Sector size and room preflight

### Sector size

The LUKS sector size is resolved before `luksFormat`:

- **`--sector-size auto`** (default): 4096 when the filesystem sector size
  is >= 4096 or unknown, else 512. If the device size is not a multiple of
  the resolved size, falls back to the largest dividing size (2048, 1024,
  512) with a stderr warning.
- **`--sector-size <N>`** (pinned): must be one of 512, 1024, 2048, 4096,
  must not exceed the filesystem sector size, and the device size must be a
  multiple. Misalignment is a hard error.

Filesystem sector size is detected via
`btrfs inspect-internal dump-super <dev>` (adapted from AsahiLocker, MIT).

### Room preflight (BEFORE mutation)

Adapted from AsahiLocker (MIT) — their audit bug was checking /boot room
AFTER encrypting; we check BEFORE any mutation:

- **Output directory**: must have room for the output image + 16 MiB header
  backup + 64 KiB slack. Checked before creating the output file.
- **`/boot`**: must have room for the 16 MiB header backup + biggest
  initramfs (rounded up to MiB) + 8 MiB slack + 4 MiB per additional
  initramfs image (excluding `*rescue*`/`*fallback*`). A stale header backup
  counts toward free space (it will be replaced). Checked before
  `configure_root` mutates anything.
- **Migration target**: existing size check now includes 256 MiB root
  headroom (`ROOM_ROOT_HEADROOM_BYTES`).

## WP5: Recovery key and header backup

### Recovery key (default on, `--no-recovery-key` opt-out)

A 256-bit recovery key (64 lowercase hex chars, no trailing newline —
byte-match what a human would type) is generated with `secrets.token_hex(32)`
and enrolled into a second keyslot via `cryptsetup luksAddKey` with the same
KDF hardening as the primary passphrase. The key file is written atomically
with mode 0600. A `recovery-README.txt` sibling explains the recovery
procedure. On enrolment failure the key file is removed (fail-closed).

For `create-image`: default path is `<output-dir>/recovery-key.txt`;
`--recovery-key-file` overrides. Refuses if the file already exists.

For `migrate`: `--recovery-key-file` is required (or `--no-recovery-key`).

### Dual header backup

`cryptsetup luksHeaderBackup` output (exactly 16 MiB) is written to two
locations, each verified by reading back the UUID:

1. `<boot>/luks-header-backup.img` — mode 0400
2. `<output-dir>/luks-header-backup.img` (create-image) or
   `<recovery-key-dir>/luks-header-backup.img` (migrate) — mode 0600

Stale backups are removed first (cryptsetup refuses to overwrite). Each
backup is verified with `cryptsetup luksDump` + UUID comparison.

### Manifest fields

The manifest now includes: `sector_size`, `kdf` (stock benchmark params,
pinned flag, memory/iterations, estimated unlock ms), `recovery_key` (path
or null), and `header_backups` (list of paths).

## WP6: KDF policy

Per user ruling (mailbox 0008), the argon2id default is the **cryptsetup
benchmark default** — no fixed pins. The policy:

- **Default**: no `--pbkdf-memory`/`--pbkdf-force-iterations` flags;
  cryptsetup's own benchmark-tuned defaults apply. `--hash sha512` is
  always pinned.
- **Floor guard**: explicit pins (`--kdf-memory` + `--kdf-iterations`, must
  be used together) are refused if below the absolute floor (1 GiB memory
  AND 9 iterations) OR weaker than the stock benchmark default (lowest work
  = iterations x memory across 3 benchmark samples). Never pbkdf2.
- **Aggressive opt-in**: `--kdf-aggressive` pins 4 GiB memory x 10
  iterations. Conflicts with explicit `--kdf-memory`/`--kdf-iterations`.

The stock benchmark is parsed from `cryptsetup benchmark --pbkdf argon2id`
output (regex on the argon2id line). If the benchmark is unusable, the stock
guard is skipped with the absolute floor still enforced. An unlock-time
estimate (relative to the 2000 ms benchmark target) is included in the
manifest.

Logic adapted from AsahiLocker (MIT): KDF profiles, floor constants, stock
guard with lowest-work-wins sampling, and the never-pbkdf2 rule.

## WP7: 12-point verification gate

The `verify` subcommand runs a 12-point gate (V1-V12) adapted from
AsahiLocker's `docs/INTERNALS.md` (MIT). V1-V7, V9-V11 are gate checks
(FAIL blocks); V8 and V12 are WARN-only.

```bash
# Offline verification against a mounted image or directory tree
sudo python3 tools/gravity-installer-luks.py verify \
  --manifest rootfs-luks.json \
  --root /mnt/root \
  --boot /mnt/root/boot

# Live verification on a booted encrypted system
sudo python3 tools/gravity-installer-luks.py verify \
  --manifest /root/rootfs-luks.json \
  --live
```

| ID  | Check | Status |
|-----|-------|--------|
| V1  | crypttab has mapper + UUID | gate |
| V2  | fstab / is /dev/mapper/<mapper>, no stale UUID= root | gate |
| V3  | /etc/default/grub has rd.luks pair (SKIP when absent) | gate |
| V4  | /etc/kernel/cmdline has rd.luks pair (SKIP when absent) | gate |
| V5  | every BLS entry has root=/dev/mapper + rd.luks pair | gate |
| V6  | grub.cfg exists (blscfg or LUKS args); ESP stub check | gate/WARN |
| V7  | non-rescue initramfs images exist and > 5 MiB | gate |
| V8  | header backup exists in /boot | WARN-only |
| V9  | dracut conf present with crypt module | gate |
| V10 | /dev/mapper/<mapper> active (--live only) | gate |
| V11 | every initramfs carries dm-crypt (via lsinitrd) | gate |
| V12 | every initramfs carries input driver (via lsinitrd) | WARN-only |

The gate prints `V1     PASS <message>` lines and a summary. Exit code 0
when no FAIL, 1 when any FAIL. V10-V12 require `--live` (or captured
outputs); without captures they report SKIP.

**Sequencing rule**: NO real-disk write until WP1-WP7 have all landed, the
WP7 gate has run green on the rehearsal image, and the user gives explicit
go/no-go.

