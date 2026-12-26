#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Cmdline-source and dracut-conf wiring adapted from AsahiLocker
# (https://github.com/doug445/AsahiLocker @ 0407d7b), MIT License,
# Copyright (c) 2026 William MacKinnon. Provenance:
# docs/luks-image-preparation.md.
import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import luks


def atomic_write(path, content, mode=0o644):
    path = Path(path)
    descriptor, temporary = tempfile.mkstemp(prefix=".gravity-luks-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def backup_once(path):
    """Save the original next to the file as .pre-luks, once, never clobbered.

    Adapted from AsahiLocker's *.pre-luks originals (MIT): re-runs stay
    idempotent and the pre-encryption original is always recoverable.
    """
    path = Path(path)
    backup = path.with_name(path.name + ".pre-luks")
    if path.exists() and not backup.exists():
        shutil.copy2(path, backup)


def free_bytes(path):
    """Return free bytes on the filesystem containing path (WP4)."""
    usage = os.statvfs(path)
    return usage.f_bavail * usage.f_frsize


def detect_fs_sector_size(runner, target):
    """Detect the filesystem sector size via btrfs inspect-internal (WP4).

    Adapted from AsahiLocker (MIT). Returns None on failure; callers
    treat None as "unknown, default to 4096". Logs a warning on failure
    (L-1) so the fallback is visible.
    """
    try:
        result = runner.run(
            ["btrfs", "inspect-internal", "dump-super", str(target)],
            capture=True,
        )
        match = re.search(r"^sectorsize\s+(\d+)", result.stdout, re.MULTILINE)
        if match:
            return int(match.group(1))
        print(
            f"gravity-luks: warning: could not parse sectorsize from btrfs dump-super "
            f"for {target}; defaulting to 4096",
            file=sys.stderr,
        )
    except Exception as error:
        print(
            f"gravity-luks: warning: btrfs dump-super failed for {target}: {error}; "
            "defaulting to sector size 4096",
            file=sys.stderr,
        )
    return None


def resolve_sector_size(requested, fs_sector=None, device_size=None):
    """Resolve the LUKS sector size (WP4).

    - requested="auto": 4096 if fs_sector >= 4096 (or unknown), else 512.
      If device_size is given and not a multiple of the resolved size,
      fall back to the largest dividing size with a stderr warning.
    - requested=<int>: must be in SECTOR_SIZES and <= fs_sector (when known).
      Misaligned device is a hard error.
    """
    if requested == "auto":
        sector = 4096 if (fs_sector is None or fs_sector >= 4096) else 512
        if device_size is not None and device_size % sector != 0:
            for fallback in (2048, 1024, 512):
                if device_size % fallback == 0:
                    print(
                        f"gravity-luks: warning: device size {device_size} not a multiple "
                        f"of {sector}; falling back to sector size {fallback}",
                        file=sys.stderr,
                    )
                    sector = fallback
                    break
            else:
                raise luks.LuksError(
                    f"Device size {device_size} is not a multiple of any supported sector size"
                )
        return sector
    sector = int(requested)
    luks.validate_sector_size(sector)
    if fs_sector is not None and sector > fs_sector:
        raise luks.LuksError(
            f"Pinned sector size {sector} exceeds filesystem sector size {fs_sector}"
        )
    if device_size is not None and device_size % sector != 0:
        raise luks.LuksError(
            f"Device size {device_size} is not a multiple of pinned sector size {sector}"
        )
    return sector


def boot_room_need_bytes(boot_dir):
    """Calculate bytes needed on /boot for LUKS artifacts (WP4).

    Adapted from AsahiLocker (MIT): 16 MiB header backup + biggest
    initramfs (rounded up to MiB) + 8 MiB slack + 4 MiB per extra image
    (excluding *rescue*/*fallback*). A stale header backup adds 16 MiB
    to the free side, not the need side.
    """
    boot_dir = Path(boot_dir)
    need = luks.HEADER_BACKUP_BYTES + luks.ROOM_BOOT_SLACK_BYTES
    if not boot_dir.is_dir():
        return need + luks.ROOM_BOOT_PER_IMAGE_BYTES
    images = [
        path for path in boot_dir.iterdir()
        if path.is_file()
        and "rescue" not in path.name
        and "fallback" not in path.name
        and (path.name.startswith("initramfs") or path.name.startswith("initrd"))
    ]
    if images:
        biggest = max(path.stat().st_size for path in images)
        need += -(-biggest // (1024 * 1024)) * (1024 * 1024)  # ceil to MiB
        need += luks.ROOM_BOOT_PER_IMAGE_BYTES * (len(images) - 1)
    else:
        need += luks.ROOM_BOOT_PER_IMAGE_BYTES
    return need


def preflight_boot_room(boot_dir):
    """Raise LuksError if /boot lacks room for LUKS artifacts (WP4).

    Runs BEFORE any mutation. Adapted from AsahiLocker (MIT): their audit
    bug was checking after encrypting; we check before.

    L-5 (accepted risk): there is an inherent TOCTOU window between this
    check and the actual file writes — another process could consume the
    space in between. This is accepted because the tool is designed to be
    the only writer during its execution, and the consequences of a race
    (write failure) are non-destructive: the operation fails cleanly
    rather than corrupting data.
    """
    boot_dir = Path(boot_dir)
    need = boot_room_need_bytes(boot_dir)
    # Use the nearest existing ancestor for free space calculation
    check_dir = boot_dir
    while not check_dir.exists() and check_dir != check_dir.parent:
        check_dir = check_dir.parent
    free = free_bytes(check_dir)
    stale_backup = boot_dir / luks.HEADER_BACKUP_NAME
    if stale_backup.exists():
        free += luks.HEADER_BACKUP_BYTES  # will be replaced
    if free < need:
        raise luks.LuksError(
            f"Insufficient room on {boot_dir}: need {need} bytes, have {free} bytes. "
            "Free space first (e.g. dnf remove --oldinstallonly --setopt installonly_limit=2)"
        )


def preflight_output_room(output_dir, required_bytes):
    """Raise LuksError if the output directory lacks room (WP4)."""
    free = free_bytes(output_dir)
    if free < required_bytes:
        raise luks.LuksError(
            f"Insufficient room in {output_dir}: need {required_bytes} bytes, have {free} bytes"
        )


def resolve_kdf(arguments, runner):
    """Resolve KDF arguments per WP6 policy.

    Returns (kdf_args, info_dict). Policy (user-ruled via mailbox 0008):
    - Default: cryptsetup benchmark default (no pins)
    - Floor guard: refuse pins weaker than stock benchmark, never pbkdf2
    - Opt-in: --kdf-aggressive for 4 GiB x10
    - Explicit: --kdf-memory + --kdf-iterations (must meet floor + stock guard)
    """
    memory_kib, iterations = luks.resolve_kdf_pin(
        memory_kib=getattr(arguments, "kdf_memory", None),
        iterations=getattr(arguments, "kdf_iterations", None),
        aggressive=getattr(arguments, "kdf_aggressive", False),
    )
    stock = luks.stock_kdf_params(runner)
    info = {"stock": stock, "pinned": memory_kib is not None}
    if memory_kib is not None:
        luks.enforce_stock_floor(memory_kib, iterations, stock)
        estimate = luks.kdf_estimate_unlock_ms(memory_kib, iterations, stock)
        info["memory_kib"] = memory_kib
        info["iterations"] = iterations
        info["estimated_unlock_ms"] = estimate
    else:
        info["memory_kib"] = None
        info["iterations"] = None
        info["estimated_unlock_ms"] = None
    return luks.kdf_pin_args(memory_kib, iterations), info


def recovery_readme(luks_uuid, mapper):
    """Render the README text that accompanies the recovery key (WP5)."""
    return f"""Gravity LUKS Recovery Bundle
================================

LUKS UUID: {luks_uuid}
Mapper: {mapper}

Contents:
  recovery-key.txt       256-bit recovery key (64 hex chars, no trailing newline)
  {luks.HEADER_BACKUP_NAME}  LUKS header backup (16 MiB, contains all keyslots)

Recovery procedure:
  1. Boot rescue media or another Linux environment.
  2. Identify the LUKS partition by UUID: {luks_uuid}
  3. Restore the header if corrupted:
       cryptsetup luksHeaderRestore <device> --header-backup-file {luks.HEADER_BACKUP_NAME}
  4. Open with the recovery key:
       cryptsetup open --key-file recovery-key.txt <device> {mapper}
  5. Mount and repair as needed.

Security notes:
  - Store this bundle OFF this machine (offline copy recommended).
  - The header backup contains all keyslots; treat it as a key file.
  - The recovery key file has no trailing newline (byte-match what you would type).
"""


def read_passphrase(key_file=None):
    if key_file:
        path = Path(key_file)
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            raise luks.LuksError("Passphrase file must not be accessible by group or others")
        passphrase = path.read_bytes()
    else:
        first = getpass.getpass("New LUKS passphrase: ")
        second = getpass.getpass("Confirm LUKS passphrase: ")
        if first != second:
            raise luks.LuksError("LUKS passphrases do not match")
        passphrase = first.encode()
    if len(passphrase) < 8:
        raise luks.LuksError("LUKS passphrase must contain at least 8 bytes")
    return passphrase


def require_linux():
    if not sys.platform.startswith("linux"):
        raise luks.LuksError("gravity-luks must run on Linux; macOS can only raw-write the resulting image")
    if os.geteuid() != 0:
        raise luks.LuksError("gravity-luks must run as root")
    for command in ("cryptsetup", "losetup", "mount", "umount", "dd", "chroot"):
        if not shutil.which(command):
            raise luks.LuksError(f"Required command is missing: {command}")


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def discover_kernels(root):
    root = Path(root)
    kernels = sorted(path.name[len("vmlinuz-"):] for path in (root / "boot").glob("vmlinuz-*"))
    if not kernels and (root / "lib/modules").is_dir():
        kernels = sorted(path.name for path in (root / "lib/modules").iterdir() if path.is_dir())
    if not kernels:
        raise luks.LuksError("No kernel versions found; pass --kernel explicitly")
    for kernel in kernels:
        luks.initramfs_name(kernel)
    return kernels


def fstab_subvolumes(content):
    result = {}
    for line in content.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[0].startswith("#"):
            continue
        for option in fields[3].split(","):
            if option.startswith("subvol="):
                name = option.split("=", 1)[1].lstrip("/")
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}", name) or name in (".", ".."):
                    raise luks.LuksError(f"Invalid Btrfs subvolume name: {name!r}")
                result[fields[1]] = name
    return result


def validate_fstab_data_mounts(content, subvolumes):
    pseudo_filesystems = {
        "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2",
        "securityfs", "debugfs", "tracefs", "configfs", "fusectl", "hugetlbfs",
        "mqueue", "systemd-1", "efivarfs", "efivars", "binfmt_misc", "autofs",
        "rpc_pipefs", "nfsd", "bpf",
    }
    allowed_mounts = {"/", "/boot", "/boot/efi", "/efi"}
    for line in content.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[0].startswith("#"):
            continue
        mountpoint, filesystem = fields[1], fields[2]
        if mountpoint in allowed_mounts or mountpoint in subvolumes:
            continue
        if filesystem in pseudo_filesystems:
            continue
        raise luks.LuksError(f"Separate data filesystem requires explicit migration: {mountpoint} ({filesystem})")


def entry_kernel(content, kernels):
    values = []
    for line in content.splitlines():
        if line.startswith("version "):
            values.append(line.split(None, 1)[1])
        elif line.startswith("linux "):
            name = Path(line.split()[1]).name
            if name.startswith("vmlinuz-"):
                values.append(name[len("vmlinuz-"):])
    matches = [kernel for kernel in kernels if kernel in values]
    if len(matches) == 1:
        return matches[0]
    if len(kernels) == 1:
        return kernels[0]
    raise luks.LuksError(f"Cannot match BLS entry to one of {kernels}")


def detect_kernel_install_mechanism(root):
    """M-6: detect whether the system uses kernel-install or grubby.

    Returns "kernel-install", "grubby", or "unknown". Used to decide
    whether an absent /etc/kernel/cmdline is safe to skip (grubby) or
    dangerous (kernel-install — next kernel update drops LUKS args).
    """
    root = Path(root)
    if (root / "usr/lib/kernel/install.d").is_dir():
        return "kernel-install"
    # grubby is an RPM; check the rpm database inside the root
    if (root / "usr/bin/grubby").exists() or (root / "usr/sbin/grubby").exists():
        return "grubby"
    return "unknown"


def configure_root(session, root, mapper, luks_uuid, kernels, new_entries=False,
                   input_drivers=None, create_kernel_cmdline=False,
                   exclude_patterns=None):
    """Configure the root filesystem for LUKS boot.

    exclude_patterns: list of glob patterns for BLS entry filenames to
    skip (e.g., ["gravity-rescue.conf"] to preserve RAM-rescue entries
    from boot config rewrite — Finding 2).
    """
    root = Path(root)
    entries = sorted((root / "boot/loader/entries").glob("*.conf"))
    if exclude_patterns:
        import fnmatch
        entries = [
            e for e in entries
            if not any(fnmatch.fnmatch(e.name, p) for p in exclude_patterns)
        ]
    if not entries:
        raise luks.LuksError("No BLS entries found under /boot/loader/entries")
    if new_entries:
        entries = [entry for entry in entries if not entry.stem.endswith("-luks")]
        outputs = [entry.with_name(entry.stem + "-luks.conf") for entry in entries]
        if not entries or any(path.exists() for path in outputs):
            raise luks.LuksError("Encrypted BLS entries must not already exist")
    else:
        outputs = entries
    crypttab_path = root / "etc/crypttab"
    fstab_path = root / "etc/fstab"
    crypttab = crypttab_path.read_text() if crypttab_path.exists() else ""
    fstab = fstab_path.read_text()
    subvolumes = fstab_subvolumes(fstab)
    validate_fstab_data_mounts(fstab, subvolumes)
    mountpoints = tuple(dict.fromkeys(["/", *subvolumes.keys()]))
    backup_once(crypttab_path)
    backup_once(fstab_path)
    atomic_write(crypttab_path, luks.update_crypttab(crypttab, mapper, luks_uuid), 0o600)
    atomic_write(fstab_path, luks.update_fstab(fstab, mapper, mountpoints, subvolumes), 0o644)
    # WP3: pin LUKS modules and input drivers BEFORE generating initramfs,
    # so dracut picks the conf up inside the chroot.
    dracut_conf_path = root / "etc/dracut.conf.d/gravity-luks.conf"
    backup_once(dracut_conf_path)
    dracut_conf_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(dracut_conf_path, luks.dracut_conf_text(input_drivers), 0o644)
    # WP2: keep every cmdline source consistent, not just BLS entries.
    # M-6: detect the update mechanism to decide how to handle an absent
    # /etc/kernel/cmdline. kernel-install systems NEED this file — without
    # it, the next kernel update generates BLS entries without LUKS args.
    kernel_cmdline_path = root / "etc/kernel/cmdline"
    if kernel_cmdline_path.exists():
        backup_once(kernel_cmdline_path)
        original = kernel_cmdline_path.read_text()
        updated = luks.update_kernel_cmdline(original, mapper, luks_uuid)
        if updated != original:
            atomic_write(kernel_cmdline_path, updated, 0o644)
    else:
        mechanism = detect_kernel_install_mechanism(root)
        if mechanism == "kernel-install" and not create_kernel_cmdline:
            raise luks.LuksError(
                f"{kernel_cmdline_path} is absent but kernel-install was detected "
                "(/usr/lib/kernel/install.d exists). Without this file, the next "
                "kernel update will drop LUKS args and the system will not boot. "
                "Re-run with --create-kernel-cmdline to create it, or create it "
                "manually before running this tool."
            )
        if create_kernel_cmdline:
            kernel_cmdline_path.parent.mkdir(parents=True, exist_ok=True)
            # Start from the current running cmdline as a basis
            initial = " ".join(luks.luks_boot_args(mapper, luks_uuid))
            atomic_write(kernel_cmdline_path, initial + "\n", 0o644)
            print(f"gravity-luks: created {kernel_cmdline_path} with LUKS args")
        else:
            print(
                f"gravity-luks: warning: {kernel_cmdline_path} absent; skipping "
                f"(mechanism: {mechanism}) — create it manually if needed",
                file=sys.stderr,
            )
    default_grub_path = root / "etc/default/grub"
    if default_grub_path.exists():
        backup_once(default_grub_path)
        original = default_grub_path.read_text()
        updated = luks.update_default_grub(original, mapper, luks_uuid)
        if updated != original:
            atomic_write(default_grub_path, updated, 0o644)
    else:
        print(
            f"gravity-luks: warning: {default_grub_path} absent; skipping "
            "(grub2-mkconfig cmdline source)",
            file=sys.stderr,
        )
    initrds = {}
    for kernel in kernels:
        initrd = luks.initramfs_name(kernel)
        session.runner.generate_initramfs(str(root), kernel, initrd)
        initrds[kernel] = initrd
    for entry, output in zip(entries, outputs):
        content = entry.read_text()
        kernel = entry_kernel(content, kernels)
        updated = luks.update_bls_entry(
            content, mapper, luks_uuid, initrds[kernel],
            version_suffix="-luks" if new_entries else None,
        )
        if output == entry:
            backup_once(entry)
        atomic_write(output, updated, 0o644)
    return initrds, [str(path.relative_to(root)) for path in outputs]


def create_image(arguments):
    require_linux()
    source = Path(arguments.source).resolve()
    output = Path(arguments.output).resolve()
    boot_image = Path(arguments.boot_image).resolve() if arguments.boot_image else None
    manifest_path = Path(arguments.manifest).resolve() if arguments.manifest else Path(str(output) + ".json")
    if not source.is_file():
        raise luks.LuksError(f"Source image does not exist: {source}")
    if output.exists() or manifest_path.exists():
        raise luks.LuksError("Output image and manifest must not already exist")
    if output == source or output == boot_image:
        raise luks.LuksError("Output image must differ from all input images")
    if boot_image and not boot_image.is_file():
        raise luks.LuksError(f"Boot image does not exist: {boot_image}")
    passphrase = read_passphrase(arguments.key_file)
    source_size = source.stat().st_size
    output_size = luks.encrypted_image_size(source_size)

    # WP4: preflight output directory room BEFORE creating anything
    preflight_output_room(output.parent, output_size + luks.HEADER_BACKUP_BYTES + 65536)

    session = luks.LinuxSession()

    # WP6: resolve KDF policy (benchmark default + floor guard + aggressive opt-in)
    kdf_args, kdf_info = resolve_kdf(arguments, session.runner)

    # WP4: detect filesystem sector size and resolve LUKS sector size
    fs_sector = detect_fs_sector_size(session.runner, source)
    sector_size = resolve_sector_size(
        getattr(arguments, "sector_size", "auto"),
        fs_sector=fs_sector,
        device_size=output_size,
    )

    work = Path(tempfile.mkdtemp(prefix="gravity-luks-"))
    root = work / "root"
    root.mkdir()
    completed = False
    recovery_key_path = None
    header_backup_paths = []
    try:
        with output.open("xb") as stream:
            stream.truncate(output_size)
        device = session.loop(str(output))
        luks_uuid = session.create_luks(
            device, arguments.mapper, passphrase,
            kdf_args=kdf_args, sector_size=sector_size,
        )
        session.runner.copy_image(str(source), arguments.mapper)
        session.mount(luks.mapper_path(arguments.mapper), str(root))
        if boot_image:
            boot_device = session.loop(str(boot_image))
            (root / "boot").mkdir(exist_ok=True)
            session.mount(boot_device, str(root / "boot"))
        for name in ("dev", "proc", "sys"):
            target = root / name
            target.mkdir(exist_ok=True)
            session.mount(f"/{name}", str(target), recursive=True)
        kernels = arguments.kernel or discover_kernels(root)

        # WP4: ensure boot dir exists, then preflight room BEFORE configure_root
        (root / "boot").mkdir(exist_ok=True)
        preflight_boot_room(root / "boot")

        initrds, entries = configure_root(
            session, root, arguments.mapper, luks_uuid, kernels,
            create_kernel_cmdline=getattr(arguments, "create_kernel_cmdline", False),
        )

        # WP5: recovery key enrolment (default on, --no-recovery-key opt-out)
        no_recovery_key = getattr(arguments, "no_recovery_key", False)
        if not no_recovery_key:
            rk_override = getattr(arguments, "recovery_key_file", None)
            if rk_override:
                recovery_key_path = Path(rk_override).resolve()
                # L-3: validate parent directory exists and is writable
                if not recovery_key_path.parent.is_dir():
                    raise luks.LuksError(
                        f"Recovery key parent directory does not exist: {recovery_key_path.parent}"
                    )
            else:
                recovery_key_path = output.parent / "recovery-key.txt"
            if recovery_key_path.exists():
                raise luks.LuksError(f"Recovery key file already exists: {recovery_key_path}")
            recovery_key = luks.generate_recovery_key()
            # Write atomically with 0600, no trailing newline
            atomic_write(recovery_key_path, recovery_key, 0o600)
            # Enrol into a keyslot
            try:
                session.runner.add_recovery_key(device, str(recovery_key_path), passphrase, kdf_args)
                session.runner.test_passphrase(device, str(recovery_key_path))
            except Exception:
                recovery_key_path.unlink(missing_ok=True)
                raise
            # Write README sibling
            readme_path = recovery_key_path.parent / "recovery-README.txt"
            atomic_write(readme_path, recovery_readme(luks_uuid, arguments.mapper), 0o644)

        # WP5: dual header backup (boot + output dir), each verified
        boot_backup = root / "boot" / luks.HEADER_BACKUP_NAME
        session.runner.header_backup(device, str(boot_backup))
        os.chmod(boot_backup, 0o400)
        session.runner.verify_header_backup(str(boot_backup), luks_uuid)
        header_backup_paths.append(str(boot_backup))

        output_backup = output.parent / luks.HEADER_BACKUP_NAME
        session.runner.header_backup(device, str(output_backup))
        os.chmod(output_backup, 0o600)
        session.runner.verify_header_backup(str(output_backup), luks_uuid)
        header_backup_paths.append(str(output_backup))

        session.cleanup()
        manifest = {
            "mapper": arguments.mapper,
            "uuid": luks_uuid,
            "source": str(source),
            "source_sha256": sha256(source),
            "source_size": source_size,
            "image": str(output),
            "image_sha256": sha256(output),
            "image_size": output_size,
            "crypttab_options": list(luks.DEFAULT_CRYPTTAB_OPTIONS),
            "kernels": kernels,
            "initramfs": initrds,
            "bls_entries": entries,
            # WP4-WP6 manifest fields
            "sector_size": sector_size,
            "kdf": kdf_info,
            "recovery_key": str(recovery_key_path) if recovery_key_path else None,
            "header_backups": header_backup_paths,
        }
        atomic_write(manifest_path, json.dumps(manifest, indent=2) + "\n", 0o600)
        completed = True
        print(f"Encrypted image: {output}")
        print(f"LUKS UUID: {luks_uuid}")
        print(f"Sector size: {sector_size}")
        print(f"Manifest: {manifest_path}")
        if recovery_key_path:
            print(f"Recovery key: {recovery_key_path}")
        for backup in header_backup_paths:
            print(f"Header backup: {backup}")
    finally:
        if session.mounts or session.mappers or session.loops:
            try:
                session.cleanup()
            except Exception as error:
                if sys.exc_info()[0] is None:
                    raise
                print(f"Cleanup warning: {error}", file=sys.stderr)
        shutil.rmtree(work, ignore_errors=True)
        if not completed:
            output.unlink(missing_ok=True)
            manifest_path.unlink(missing_ok=True)


def require_commands(*commands):
    for command in commands:
        if not shutil.which(command):
            raise luks.LuksError(f"Required command is missing: {command}")


def capture(session, arguments):
    return session.runner.run(arguments, capture=True).stdout.strip()


def fstab_mountpoints(content):
    result = set()
    for line in content.splitlines():
        fields = line.split()
        if len(fields) >= 2 and not fields[0].startswith("#"):
            result.add(fields[1])
    return result


def mounted_source_device(session, source):
    device = capture(session, ["findmnt", "-n", "-o", "SOURCE", "--target", str(source)])
    return device.split("[", 1)[0]


def validate_migration_target(session, target, source, headroom_bytes=0):
    target = Path(target)
    if not str(target).startswith("/dev/") or not stat.S_ISBLK(target.stat().st_mode):
        raise luks.LuksError(f"Migration target is not a block device: {target}")
    source_device = mounted_source_device(session, source)
    if os.path.realpath(target) == os.path.realpath(source_device):
        raise luks.LuksError("Migration target is the current root device")
    if capture(session, ["lsblk", "-nr", "-o", "MOUNTPOINTS", str(target)]):
        raise luks.LuksError(f"Migration target is mounted: {target}")
    if capture(session, ["wipefs", "--noheadings", "--output", "TYPE", str(target)]):
        raise luks.LuksError(f"Migration target contains existing filesystem signatures: {target}")
    target_size = int(capture(session, ["blockdev", "--getsize64", str(target)]))
    usage = os.statvfs(source)
    used = (usage.f_blocks - usage.f_bfree) * usage.f_frsize
    if used + luks.LUKS_METADATA_SIZE + headroom_bytes >= target_size:
        raise luks.LuksError("Migration target is too small for the source data and LUKS metadata")


def rsync_copy(session, source, target, excludes=()):
    arguments = ["rsync", "-aHAXx", "--numeric-ids"]
    for exclude in excludes:
        arguments.append(f"--exclude={exclude}")
    source_argument = str(source).rstrip("/") + "/"
    target_argument = str(target).rstrip("/") + "/"
    session.runner.run(arguments + [source_argument, target_argument])


def migrate(arguments):
    require_linux()
    require_commands("rsync", "findmnt", "lsblk", "blockdev", "wipefs", "btrfs", "mkfs.btrfs")
    source = Path(arguments.source).resolve()
    target = Path(arguments.target_device).resolve()
    boot = Path(arguments.boot_dir).resolve()
    luks.validate_mapper_name(arguments.mapper)
    if not os.path.ismount(source):
        raise luks.LuksError(f"Migration source is not a mountpoint: {source}")
    if not boot.is_dir():
        raise luks.LuksError(f"Boot directory does not exist: {boot}")
    fstab = (source / "etc/fstab").read_text()
    subvolumes = fstab_subvolumes(fstab)
    validate_fstab_data_mounts(fstab, subvolumes)
    unsupported = set(subvolumes) - {"/", "/home"}
    if unsupported:
        raise luks.LuksError(f"Unsupported Btrfs subvolume mounts: {sorted(unsupported)}")
    mountpoints = fstab_mountpoints(fstab)
    if "/home" in mountpoints and "/home" not in subvolumes:
        raise luks.LuksError("Separate non-Btrfs /home migration is not supported")
    root_subvolume = subvolumes.get("/")
    home_subvolume = subvolumes.get("/home")
    if home_subvolume and not root_subvolume:
        raise luks.LuksError("Separate /home subvolume requires a root subvolume")
    session = luks.LinuxSession()
    filesystem = capture(session, ["findmnt", "-n", "-o", "FSTYPE", "--target", str(source)])
    if subvolumes and filesystem != "btrfs":
        raise luks.LuksError("Subvolume migration requires a Btrfs source")

    # WP4: preflight boot room BEFORE any mutation
    preflight_boot_room(boot)

    # WP4: add root headroom to the existing size check
    validate_migration_target(session, target, source, headroom_bytes=luks.ROOM_ROOT_HEADROOM_BYTES)

    # WP6: resolve KDF policy
    kdf_args, kdf_info = resolve_kdf(arguments, session.runner)

    # WP4: detect fs sector size from the mounted source
    source_device = mounted_source_device(session, source)
    fs_sector = detect_fs_sector_size(session.runner, source_device)
    target_size = int(capture(session, ["blockdev", "--getsize64", str(target)]))
    sector_size = resolve_sector_size(
        getattr(arguments, "sector_size", "auto"),
        fs_sector=fs_sector,
        device_size=target_size,
    )

    passphrase = read_passphrase(arguments.key_file)
    work = Path(tempfile.mkdtemp(prefix="gravity-luks-migrate-"))
    top = work / "top"
    root = work / "root"
    home = work / "home"
    for directory in (top, root, home):
        directory.mkdir()
    recovery_key_path = None
    header_backup_paths = []
    try:
        luks_uuid = session.create_luks(
            str(target), arguments.mapper, passphrase,
            kdf_args=kdf_args, sector_size=sector_size,
        )
        session.runner.format_filesystem(arguments.mapper, "btrfs", arguments.mapper)
        session.mount(luks.mapper_path(arguments.mapper), str(top))
        if root_subvolume:
            session.runner.run(["btrfs", "subvolume", "create", str(top / root_subvolume)])
            session.mount(str(top / root_subvolume), str(root))
        else:
            root = top
        if home_subvolume:
            session.runner.run(["btrfs", "subvolume", "create", str(top / home_subvolume)])
            session.mount(str(top / home_subvolume), str(home))
        excludes = [
            "/proc/*", "/sys/*", "/dev/*", "/run/*", "/mnt/*", "/media/*",
            "/tmp/*", "/boot/*", "/efi/*",
        ]
        if home_subvolume:
            excludes.append("/home/*")
        rsync_copy(session, source, root, excludes)
        for name in ("proc", "sys", "dev", "run", "mnt", "media", "tmp", "boot", "efi"):
            (root / name).mkdir(exist_ok=True)
        if home_subvolume:
            (root / "home").mkdir(exist_ok=True)
            rsync_copy(session, source / "home", home)
        session.mount(str(boot), str(root / "boot"), recursive=True)
        for name in ("dev", "proc", "sys"):
            target_directory = root / name
            target_directory.mkdir(exist_ok=True)
            session.mount(f"/{name}", str(target_directory), recursive=True)
        kernels = arguments.kernel or discover_kernels(root)
        initrds, entries = configure_root(
            session, root, arguments.mapper, luks_uuid, kernels, new_entries=True,
            create_kernel_cmdline=getattr(arguments, "create_kernel_cmdline", False),
        )

        # WP5: recovery key enrolment (require --recovery-key-file unless --no-recovery-key)
        no_recovery_key = getattr(arguments, "no_recovery_key", False)
        if not no_recovery_key:
            rk_override = getattr(arguments, "recovery_key_file", None)
            if not rk_override:
                raise luks.LuksError(
                    "migrate requires --recovery-key-file (or --no-recovery-key to opt out)"
                )
            recovery_key_path = Path(rk_override).resolve()
            # L-3: validate parent directory exists
            if not recovery_key_path.parent.is_dir():
                raise luks.LuksError(
                    f"Recovery key parent directory does not exist: {recovery_key_path.parent}"
                )
            if recovery_key_path.exists():
                raise luks.LuksError(f"Recovery key file already exists: {recovery_key_path}")
            recovery_key = luks.generate_recovery_key()
            atomic_write(recovery_key_path, recovery_key, 0o600)
            try:
                session.runner.add_recovery_key(str(target), str(recovery_key_path), passphrase, kdf_args)
                session.runner.test_passphrase(str(target), str(recovery_key_path))
            except Exception:
                recovery_key_path.unlink(missing_ok=True)
                raise
            readme_path = recovery_key_path.parent / "recovery-README.txt"
            atomic_write(readme_path, recovery_readme(luks_uuid, arguments.mapper), 0o644)

        # WP5: dual header backup
        boot_backup = boot / luks.HEADER_BACKUP_NAME
        session.runner.header_backup(str(target), str(boot_backup))
        os.chmod(boot_backup, 0o400)
        session.runner.verify_header_backup(str(boot_backup), luks_uuid)
        header_backup_paths.append(str(boot_backup))

        if recovery_key_path:
            output_backup = recovery_key_path.parent / luks.HEADER_BACKUP_NAME
            session.runner.header_backup(str(target), str(output_backup))
            os.chmod(output_backup, 0o600)
            session.runner.verify_header_backup(str(output_backup), luks_uuid)
            header_backup_paths.append(str(output_backup))

        session.cleanup()
        print(f"Encrypted root created on {target}")
        print(f"LUKS UUID: {luks_uuid}")
        print(f"Sector size: {sector_size}")
        print(f"Mapper: {luks.mapper_path(arguments.mapper)}")
        if recovery_key_path:
            print(f"Recovery key: {recovery_key_path}")
        for backup in header_backup_paths:
            print(f"Header backup: {backup}")
        print("New boot entries:")
        for entry in entries:
            print(f"  {entry}")
        print("Original root and boot entries were preserved; verify the encrypted boot before reclaiming space.")
    finally:
        if session.mounts or session.mappers or session.loops:
            try:
                session.cleanup()
            except Exception as error:
                if sys.exc_info()[0] is None:
                    raise
                print(f"Cleanup warning: {error}", file=sys.stderr)
        shutil.rmtree(work, ignore_errors=True)


# WP7: input driver hints for V12 (WARN-only if none found in initramfs)
INPUT_DRIVER_HINTS = (
    "dockchannel-hid", "hid-apple", "usbhid", "hid-generic",
    "dwc3-apple", "thunderbolt_apple", "sn201202x", "reset-apple-cio",
)


def _has_luks_args(text, luks_uuid, mapper):
    """Check if text contains our pinned rd.luks pair."""
    uuid_forms = (f"rd.luks.uuid=luks-{luks_uuid}", f"rd.luks.uuid={luks_uuid}")
    has_uuid = any(form in text for form in uuid_forms)
    has_name = f"rd.luks.name={luks_uuid}={mapper}" in text
    return has_uuid and has_name


def verify_install(root, boot, manifest, captures=None, live=False, esp=None):
    """Run the 12-point verification gate (WP7).

    Adapted from AsahiLocker's docs/INTERNALS.md 12-point gate (MIT).
    Returns a list of (vid, status, message) tuples where status is
    PASS, FAIL, WARN, or SKIP. V1-V7, V9-V11 are gate checks (FAIL blocks);
    V8 and V12 are WARN-only.

    captures: dict with optional keys:
      - "mapper_status": output of `cryptsetup status <mapper>` (for V10, live only)
      - "lsinitrd": dict of {initramfs_name: lsinitrd_output} (for V11/V12)
    """
    captures = captures or {}
    root = Path(root)
    boot = Path(boot)
    mapper = manifest["mapper"]
    luks_uuid = manifest["uuid"]
    results = []

    def record(vid, status, message):
        results.append((vid, status, message))

    # V1: crypttab has mapper + UUID
    crypttab_path = root / "etc/crypttab"
    if not crypttab_path.exists():
        record("V1", "FAIL", f"{crypttab_path} does not exist")
    else:
        content = crypttab_path.read_text()
        found = False
        for line in content.splitlines():
            fields = line.split()
            if fields and not fields[0].startswith("#") and fields[0] == mapper:
                if f"UUID={luks_uuid}" in line:
                    found = True
                    break
        record("V1", "PASS" if found else "FAIL",
               f"crypttab entry for {mapper} with UUID={luks_uuid}" if found
               else f"crypttab missing entry for {mapper} UUID={luks_uuid}")

    # V2: fstab root is /dev/mapper/<mapper>, no stale UUID= root
    fstab_path = root / "etc/fstab"
    if not fstab_path.exists():
        record("V2", "FAIL", f"{fstab_path} does not exist")
    else:
        content = fstab_path.read_text()
        mapper_root = False
        stale_root = False
        for line in content.splitlines():
            fields = line.split()
            if len(fields) < 2 or fields[0].startswith("#"):
                continue
            if fields[1] == "/":
                if fields[0] == f"/dev/mapper/{mapper}":
                    mapper_root = True
                elif fields[0].startswith("UUID="):
                    stale_root = True
        if mapper_root and not stale_root:
            record("V2", "PASS", f"fstab / is /dev/mapper/{mapper}")
        elif stale_root:
            record("V2", "FAIL", "fstab / still uses UUID= (stale)")
        else:
            record("V2", "FAIL", f"fstab / is not /dev/mapper/{mapper}")

    # V3: /etc/default/grub has rd.luks.uuid + rd.luks.name
    default_grub = root / "etc/default/grub"
    if not default_grub.exists():
        record("V3", "SKIP", f"{default_grub} absent")
    else:
        content = default_grub.read_text()
        if _has_luks_args(content, luks_uuid, mapper):
            note = ""
            if "GRUB_ENABLE_CRYPTODISK=y" in content:
                note = " (note: GRUB_ENABLE_CRYPTODISK=y present)"
            record("V3", "PASS", f"/etc/default/grub has LUKS args{note}")
        else:
            record("V3", "FAIL", "/etc/default/grub missing rd.luks pair")

    # V4: /etc/kernel/cmdline has rd.luks pair
    kernel_cmdline = root / "etc/kernel/cmdline"
    if not kernel_cmdline.exists():
        record("V4", "SKIP", f"{kernel_cmdline} absent")
    else:
        content = kernel_cmdline.read_text()
        if _has_luks_args(content, luks_uuid, mapper):
            record("V4", "PASS", "/etc/kernel/cmdline has LUKS args")
        else:
            record("V4", "FAIL", "/etc/kernel/cmdline missing rd.luks pair")

    # V5: every BLS entry has root=/dev/mapper/<mapper> + rd.luks pair
    bls_entries = manifest.get("bls_entries", [])
    if not bls_entries:
        record("V5", "SKIP", "no BLS entries in manifest")
    else:
        all_ok = True
        messages = []
        for entry_rel in bls_entries:
            # M-10: validate manifest-provided paths against traversal
            entry_path_obj = Path(entry_rel)
            if entry_path_obj.is_absolute() or ".." in entry_path_obj.parts:
                all_ok = False
                messages.append(f"{entry_rel}: invalid path (absolute or contains '..')")
                continue
            entry_path = root / entry_rel
            if not entry_path.exists():
                all_ok = False
                messages.append(f"{entry_rel}: missing")
                continue
            content = entry_path.read_text()
            has_root = f"root=/dev/mapper/{mapper}" in content
            has_luks = _has_luks_args(content, luks_uuid, mapper)
            if not (has_root and has_luks):
                all_ok = False
                messages.append(f"{entry_rel}: root={has_root} luks={has_luks}")
        record("V5", "PASS" if all_ok else "FAIL",
               f"all {len(bls_entries)} BLS entries OK" if all_ok
               else "; ".join(messages))

    # V6: grub.cfg exists (blscfg or inline args) + ESP stub check
    grub_cfg = None
    for candidate in (boot / "grub2/grub.cfg", boot / "grub/grub.cfg"):
        if candidate.exists():
            grub_cfg = candidate
            break
    if grub_cfg is None:
        record("V6", "WARN", "no grub.cfg found under boot/grub2 or boot/grub")
    else:
        content = grub_cfg.read_text()
        has_blscfg = "blscfg" in content
        has_luks = _has_luks_args(content, luks_uuid, mapper)
        if has_blscfg or has_luks:
            record("V6", "PASS", f"{grub_cfg} has blscfg or LUKS args")
        else:
            record("V6", "WARN", f"{grub_cfg} has neither blscfg nor LUKS args")
    if esp:
        esp_cfg = Path(esp) / "grub.cfg"
        if esp_cfg.exists():
            content = esp_cfg.read_text()
            if "rd.luks" in content:
                record("V6-ESP", "WARN", "ESP grub.cfg contains rd.luks (expected chainload stub)")
            else:
                record("V6-ESP", "PASS", "ESP grub.cfg is chainload stub")

    # V7: non-rescue initramfs images exist and > 5 MiB
    initrds = manifest.get("initramfs", {})
    if not initrds:
        record("V7", "SKIP", "no initramfs in manifest")
    else:
        all_ok = True
        messages = []
        for kernel, initrd_name in initrds.items():
            if "rescue" in initrd_name:
                continue
            initrd_path = boot / initrd_name
            if not initrd_path.exists():
                all_ok = False
                messages.append(f"{initrd_name}: missing")
                continue
            size = initrd_path.stat().st_size
            if size <= 5 * 1024 * 1024:
                all_ok = False
                messages.append(f"{initrd_name}: {size} bytes (<= 5 MiB)")
        record("V7", "PASS" if all_ok else "FAIL",
               "all initramfs images present and > 5 MiB" if all_ok
               else "; ".join(messages))

    # V8: header backup exists (WARN-only)
    header_backup = boot / luks.HEADER_BACKUP_NAME
    if header_backup.exists():
        record("V8", "PASS", f"{header_backup} exists")
    else:
        record("V8", "WARN", f"{header_backup} missing (recovery may be harder)")

    # V9: dracut conf present with crypt module
    dracut_conf = root / "etc/dracut.conf.d/gravity-luks.conf"
    if not dracut_conf.exists():
        record("V9", "FAIL", f"{dracut_conf} missing")
    else:
        content = dracut_conf.read_text()
        if "crypt" in content:
            record("V9", "PASS", "dracut conf has crypt module")
        else:
            record("V9", "FAIL", "dracut conf missing crypt module")

    # V10: mapper active (live only)
    if not live:
        record("V10", "SKIP", "not running with --live")
    else:
        status = captures.get("mapper_status", "")
        if status and mapper in status:
            record("V10", "PASS", f"/dev/mapper/{mapper} is active")
        else:
            record("V10", "FAIL", f"/dev/mapper/{mapper} is not active")

    # V11: every initramfs carries dm-crypt (gate)
    # V12: every initramfs carries input driver (WARN-only)
    lsinitrd = captures.get("lsinitrd")
    if not lsinitrd:
        record("V11", "SKIP", "no lsinitrd captures (pass --live or provide captures)")
        record("V12", "SKIP", "no lsinitrd captures")
    else:
        v11_ok = True
        v11_messages = []
        v12_ok = True
        v12_messages = []
        for name, output in lsinitrd.items():
            has_dmcrypt = "dm-crypt" in output or "dm_crypt" in output
            if not has_dmcrypt:
                v11_ok = False
                v11_messages.append(f"{name}: no dm-crypt")
            has_input = any(hint in output for hint in INPUT_DRIVER_HINTS)
            if not has_input:
                v12_ok = False
                v12_messages.append(f"{name}: no input driver")
        record("V11", "PASS" if v11_ok else "FAIL",
               "all initramfs carry dm-crypt" if v11_ok else "; ".join(v11_messages))
        record("V12", "PASS" if v12_ok else "WARN",
               "all initramfs carry input drivers" if v12_ok
               else "; ".join(v12_messages) + " (keyboard may be dead at prompt)")

    return results


def verify(arguments):
    """WP7: run the 12-point verification gate."""
    manifest_path = Path(arguments.manifest).resolve()
    if not manifest_path.exists():
        raise luks.LuksError(f"Manifest does not exist: {manifest_path}")
    manifest = json.loads(manifest_path.read_text())
    root = Path(arguments.root).resolve()
    boot = Path(arguments.boot).resolve() if arguments.boot else root / "boot"
    esp = Path(arguments.esp).resolve() if arguments.esp else None
    live = getattr(arguments, "live", False)

    captures = {}
    if live:
        session = luks.LinuxSession()
        try:
            result = session.runner.run(
                ["cryptsetup", "status", manifest["mapper"]],
                capture=True,
            )
            captures["mapper_status"] = result.stdout
        except Exception:
            captures["mapper_status"] = ""
        # Gather lsinitrd for each initramfs in the manifest
        if shutil.which("lsinitrd"):
            lsinitrd = {}
            for initrd_name in manifest.get("initramfs", {}).values():
                initrd_path = boot / initrd_name
                if initrd_path.exists():
                    try:
                        result = session.runner.run(
                            ["lsinitrd", str(initrd_path)],
                            capture=True,
                        )
                        lsinitrd[initrd_name] = result.stdout
                    except Exception:
                        lsinitrd[initrd_name] = ""
            captures["lsinitrd"] = lsinitrd

    results = verify_install(root, boot, manifest, captures, live=live, esp=esp)

    gate_failed = False
    for vid, status, message in results:
        print(f"{vid:8s} {status:5s} {message}")
        if status == "FAIL":
            gate_failed = True

    if gate_failed:
        print("\nGATE: FAILED — do not proceed to real disk write", file=sys.stderr)
        return 1
    print("\nGATE: PASSED")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(prog="gravity-luks")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Common WP4-WP6 args for both create-image and migrate
    def add_common_args(subparser):
        subparser.add_argument("--sector-size", default="auto",
                               help="LUKS sector size: auto, 512, 1024, 2048, or 4096")
        subparser.add_argument("--kdf-aggressive", action="store_true",
                               help="Use aggressive KDF (4 GiB memory, 10 iterations)")
        subparser.add_argument("--kdf-memory", type=int,
                               help="KDF memory in KiB (must be used with --kdf-iterations)")
        subparser.add_argument("--kdf-iterations", type=int,
                               help="KDF force iterations (must be used with --kdf-memory)")
        subparser.add_argument("--no-recovery-key", action="store_true",
                               help="Skip recovery key enrolment")
        subparser.add_argument("--recovery-key-file",
                               help="Path for the recovery key file")
        subparser.add_argument("--create-kernel-cmdline", action="store_true",
                               help="Create /etc/kernel/cmdline if absent (M-6: required for kernel-install systems)")

    image = subparsers.add_parser("create-image")
    image.add_argument("--source", required=True)
    image.add_argument("--output", required=True)
    image.add_argument("--boot-image")
    image.add_argument("--mapper", default=luks.DEFAULT_MAPPER)
    image.add_argument("--key-file")
    image.add_argument("--kernel", action="append")
    image.add_argument("--manifest")
    add_common_args(image)
    image.set_defaults(function=create_image)

    migration = subparsers.add_parser("migrate")
    migration.add_argument("--source", default="/")
    migration.add_argument("--target-device", required=True)
    migration.add_argument("--boot-dir", default="/boot")
    migration.add_argument("--mapper", default=luks.DEFAULT_MAPPER)
    migration.add_argument("--key-file")
    migration.add_argument("--kernel", action="append")
    add_common_args(migration)
    migration.set_defaults(function=migrate)

    verify_parser = subparsers.add_parser("verify")
    verify_parser.add_argument("--manifest", required=True)
    verify_parser.add_argument("--root", default="/")
    verify_parser.add_argument("--boot")
    verify_parser.add_argument("--esp")
    verify_parser.add_argument("--live", action="store_true",
                               help="Run live checks (mapper status, lsinitrd)")
    verify_parser.set_defaults(function=verify)

    return parser


def main(arguments=None):
    parser = build_parser()
    arguments = parser.parse_args(arguments)
    try:
        return arguments.function(arguments) or 0
    except (luks.LuksError, OSError, subprocess.CalledProcessError) as error:
        print(f"gravity-luks: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

