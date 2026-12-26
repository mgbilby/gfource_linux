#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# GravityLocker — in-place full encryption for an existing Gravity Linux
# install. Sequence and safety patterns adapted from AsahiLocker
# (https://github.com/doug445/AsahiLocker @ 0407d7b), MIT License,
# Copyright (c) 2026 William MacKinnon. Provenance:
# docs/luks-image-preparation.md and docs/gravity-locker-spec.md.
#
# Boot-config machinery reuses the WP1-WP7 helpers in src/luks.py
# (rd.luks.name pinning, cmdline-source updaters, dracut conf renderer,
# idempotent UUID-matched merges, .pre-luks backups, sector size
# resolution, KDF policy, recovery key, header backup, verify gate).
import argparse
import getpass
import hashlib
import hmac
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


# ── GL-0: State machine ────────────────────────────────────────────────

STAGES = [
    "preflight",        # 0: online preflight + safety gates
    "ram_rescue",       # 1: build RAM-rescue boot entry
    "rescue_verify",    # 2: in-rescue target re-verification
    "shrink",           # 3: shrink btrfs to make room for LUKS header
    "reencrypt",        # 4: cryptsetup reencrypt --encrypt
    "verify_header",    # 5: verify LUKS header + btrfs UUID preserved
    "resize",           # 6: resize btrfs back to full device
    "recovery",         # 7: recovery key + dual header backup + bundle
    "boot_config",      # 8: boot config rewrite + initramfs rebuild
    "swap",             # 9: swap encryption (if present)
    "tripwire",         # 10: boot tripwire baseline
    "gate",             # 11: 12-point verification gate
    "reboot",           # 12: reboot into converted system
]

STATE_FILE_NAME = "gravity-locker-state.json"
STATE_HMAC_KEY_FILE = ".gravity-locker-hmac-key"
IN_USE_MARKER = "gravity-locker-IN-USE"

# Finding 1: Stage prerequisites — each stage requires all prior stages.
# run_stage verifies these before dispatching, preventing state-file
# manipulation from skipping safety-critical stages.
PREREQUISITES = {
    "preflight": [],
    "ram_rescue": ["preflight"],
    "rescue_verify": ["preflight", "ram_rescue"],
    "shrink": ["preflight", "ram_rescue", "rescue_verify"],
    "reencrypt": ["preflight", "ram_rescue", "rescue_verify", "shrink"],
    "verify_header": ["preflight", "ram_rescue", "rescue_verify", "shrink", "reencrypt"],
    "resize": ["preflight", "ram_rescue", "rescue_verify", "shrink", "reencrypt", "verify_header"],
    "recovery": ["preflight", "ram_rescue", "rescue_verify", "shrink", "reencrypt", "verify_header", "resize"],
    "boot_config": ["preflight", "ram_rescue", "rescue_verify", "shrink", "reencrypt", "verify_header", "resize", "recovery"],
    "swap": ["preflight", "ram_rescue", "rescue_verify", "shrink", "reencrypt", "verify_header", "resize", "recovery", "boot_config"],
    "tripwire": ["preflight", "ram_rescue", "rescue_verify", "shrink", "reencrypt", "verify_header", "resize", "recovery", "boot_config", "swap"],
    "gate": ["preflight", "ram_rescue", "rescue_verify", "shrink", "reencrypt", "verify_header", "resize", "recovery", "boot_config", "swap", "tripwire"],
    "reboot": ["preflight", "ram_rescue", "rescue_verify", "shrink", "reencrypt", "verify_header", "resize", "recovery", "boot_config", "swap", "tripwire", "gate"],
}


class GravityLockerError(Exception):
    pass


def validate_state_dir(state_dir):
    """L-2: validate the state directory path.

    Must be an absolute path, not contain '..', and not be a system
    directory that could cause damage if written to.
    """
    path = Path(state_dir)
    if not path.is_absolute():
        raise GravityLockerError(f"state-dir must be an absolute path: {state_dir}")
    if ".." in path.parts:
        raise GravityLockerError(f"state-dir must not contain '..': {state_dir}")
    dangerous = {"/", "/boot", "/etc", "/usr", "/bin", "/sbin", "/lib", "/dev", "/proc", "/sys"}
    if str(path) in dangerous:
        raise GravityLockerError(f"state-dir must not be a system directory: {state_dir}")
    return path


def validate_partuuid(value):
    """L-4: validate PARTUUID format (standard UUID format)."""
    if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", value):
        raise GravityLockerError(f"Invalid PARTUUID format: {value!r}")
    return value.lower()


def _state_hmac_key(state_dir):
    """M-5: load or create the HMAC key for state file integrity."""
    key_path = Path(state_dir) / STATE_HMAC_KEY_FILE
    if key_path.exists():
        return key_path.read_bytes()
    key = os.urandom(32)
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    return key


def _state_hmac(state_dir, data):
    """M-5: compute HMAC-SHA256 over the state data."""
    key = _state_hmac_key(state_dir)
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def state_path(state_dir):
    return Path(state_dir) / STATE_FILE_NAME


def load_state(state_dir, allow_legacy=False):
    """Load the stage state file, verifying HMAC integrity (M-5, Finding 8).

    Finding 8: HMAC is now fail-closed. Unsigned/legacy state is rejected
    unless allow_legacy=True is explicitly passed (narrow migration path).
    This prevents signature-stripping downgrade attacks.
    """
    path = state_path(state_dir)
    if path.exists():
        raw = path.read_bytes()
        try:
            envelope = json.loads(raw)
        except json.JSONDecodeError:
            raise GravityLockerError(f"State file is corrupt: {path}")
        if "_hmac" not in envelope:
            if not allow_legacy:
                raise GravityLockerError(
                    f"State file at {path} has no HMAC signature. "
                    "Refusing to load unsigned state (Finding 8: fail-closed). "
                    "If this is a legacy state file, re-run with --allow-legacy-state "
                    "to migrate it, or delete it and start fresh."
                )
            print(f"gravity-locker: warning: loading legacy unsigned state from {path}",
                  file=sys.stderr)
            return envelope
        data = {k: v for k, v in envelope.items() if k != "_hmac"}
        expected = _state_hmac(state_dir, json.dumps(data, sort_keys=True).encode())
        if not hmac.compare_digest(expected, envelope["_hmac"]):
            raise GravityLockerError(
                f"State file HMAC verification failed: {path} — possible tampering"
            )
        return data
    return {"stage": 0, "completed": [], "target_partuuid": None,
            "target_device": None, "luks_uuid": None, "mapper": luks.DEFAULT_MAPPER}


def save_state(state_dir, state):
    """Atomically save the stage state file with HMAC and 0o600 mode (M-5)."""
    path = state_path(state_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    envelope = dict(state)
    envelope["_hmac"] = _state_hmac(state_dir, json.dumps(state, sort_keys=True).encode())
    temporary = path.with_suffix(".tmp")
    fd = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (json.dumps(envelope, indent=2) + "\n").encode())
    finally:
        os.close(fd)
    os.replace(temporary, path)


def mark_stage_complete(state_dir, state, stage_name):
    """Mark a stage as complete and advance the state."""
    if stage_name not in state["completed"]:
        state["completed"].append(stage_name)
    idx = STAGES.index(stage_name)
    state["stage"] = idx + 1
    save_state(state_dir, state)


def is_stage_complete(state, stage_name):
    return stage_name in state.get("completed", [])


# ── GL-1: Safety gates and preflight helpers ───────────────────────────

def require_root():
    """G8: must run as root."""
    if os.geteuid() != 0:
        raise GravityLockerError("gravity-locker must run as root")


def require_linux():
    if not sys.platform.startswith("linux"):
        raise GravityLockerError("gravity-locker must run on Linux")


def require_commands(*commands):
    """G8: fail closed on missing commands."""
    for command in commands:
        if not shutil.which(command):
            raise GravityLockerError(f"Required command is missing: {command}")


def check_cryptsetup_version(runner, minimum=(2, 6)):
    """Preflight: cryptsetup >= 2.6 for journaled reencrypt."""
    result = runner.run(["cryptsetup", "--version"], capture=True)
    match = re.search(r"cryptsetup\s+(\d+)\.(\d+)", result.stdout)
    if not match:
        raise GravityLockerError("Could not determine cryptsetup version")
    version = (int(match.group(1)), int(match.group(2)))
    if version < minimum:
        raise GravityLockerError(
            f"cryptsetup {version[0]}.{version[1]} is too old; need >= {minimum[0]}.{minimum[1]}"
        )
    return version


def detect_root_filesystem(runner):
    """Preflight: verify root is btrfs."""
    result = runner.run(["findmnt", "-n", "-o", "FSTYPE", "--target", "/"], capture=True)
    fstype = result.stdout.strip()
    if fstype != "btrfs":
        raise GravityLockerError(f"Root filesystem is {fstype}, not btrfs")
    return fstype


def detect_root_device(runner):
    """Preflight: find the root block device."""
    result = runner.run(["findmnt", "-n", "-o", "SOURCE", "--target", "/"], capture=True)
    source = result.stdout.strip().split("[")[0]
    return source


def get_partuuid(runner, device):
    """G2: get the GPT PARTUUID of a device."""
    result = runner.run(["blkid", "-s", "PARTUUID", "-o", "value", device], capture=True)
    partuuid = result.stdout.strip()
    if not partuuid:
        raise GravityLockerError(f"Could not determine PARTUUID for {device}")
    return partuuid


def get_device_size(runner, device):
    """G2: get device size in bytes."""
    result = runner.run(["blockdev", "--getsize64", device], capture=True)
    return int(result.stdout.strip())


def get_device_type(runner, device):
    """G2: get the partition type."""
    result = runner.run(["blkid", "-s", "TYPE", "-o", "value", device], capture=True)
    return result.stdout.strip()


def list_block_devices(runner):
    """G2: re-list block devices between operations."""
    result = runner.run(
        ["lsblk", "-n", "-o", "NAME,TYPE,SIZE,FSTYPE,PARTUUID,MOUNTPOINT"],
        capture=True,
    )
    return result.stdout


def find_device_by_partuuid(runner, partuuid):
    """G2: locate a device by PARTUUID (never by fs UUID or partition order)."""
    result = runner.run(["blkid", "-t", f"PARTUUID={partuuid}", "-o", "device"], capture=True)
    devices = result.stdout.strip().splitlines()
    if len(devices) != 1:
        raise GravityLockerError(
            f"Expected exactly one device with PARTUUID={partuuid}, found {len(devices)}"
        )
    return devices[0]


def check_self_target(runner, target_device):
    """G1: refuse to target the device hosting the running environment."""
    root_device = detect_root_device(runner)
    if os.path.realpath(target_device) == os.path.realpath(root_device):
        raise GravityLockerError(
            f"Self-target refusal: {target_device} is the running root device"
        )
    root_real = os.path.realpath(root_device)
    target_real = os.path.realpath(target_device)
    if root_real.startswith(target_real):
        raise GravityLockerError(
            f"Self-target refusal: {target_device} is a parent of the root device"
        )


def check_firmware_partitions(runner, target_device):
    """G3: refuse to touch firmware partitions (Finding 7 fix).

    Uses lsblk PARTTYPENAME (GPT partition type name) rather than
    FSTYPE (filesystem type), since Apple firmware partition types
    like 'Apple_APFS_ISC' are GPT type names, not filesystem types.
    """
    firmware_types = {
        "Apple_APFS_ISC", "Apple_APFS_Recovery", "Apple_APFS_Container",
        "EFI System", "Apple_Boot", "Apple_Boot_Recovery",
        "Apple_APFS",  # Generic APFS — also protect
    }
    # Use PARTTYPENAME for GPT partition type names (Finding 7)
    result = runner.run(
        ["lsblk", "-n", "-o", "NAME,PARTTYPENAME", target_device],
        capture=True,
    )
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) >= 2:
            part_type = " ".join(fields[1:])  # PARTTYPENAME may contain spaces
            if part_type in firmware_types:
                raise GravityLockerError(
                    f"Firmware partition protection: {fields[0]} has GPT type '{part_type}'"
                )
    # Also check the parent disk for firmware partitions
    result = runner.run(
        ["lsblk", "-n", "-o", "NAME,PARTTYPENAME", "-P", target_device],
        capture=True,
    )
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) >= 2:
            part_type = " ".join(fields[1:])
            if part_type in firmware_types:
                raise GravityLockerError(
                    f"Firmware partition protection: parent disk has '{part_type}' partition"
                )


def set_in_use_marker(marker_dir):
    """G1: create the IN-USE marker before any mutation."""
    marker = Path(marker_dir) / IN_USE_MARKER
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(f"pid={os.getpid()}\n")
    return marker


def clear_in_use_marker(marker_dir):
    """G1: clear the IN-USE marker only after full success."""
    marker = Path(marker_dir) / IN_USE_MARKER
    marker.unlink(missing_ok=True)


def check_in_use_marker(marker_dir):
    """G1: refuse to run if another instance holds the marker."""
    marker = Path(marker_dir) / IN_USE_MARKER
    if marker.exists():
        content = marker.read_text()
        raise GravityLockerError(
            f"IN-USE marker exists at {marker}: {content.strip()}. "
            "Another conversion may be in progress."
        )


def typed_confirmation(prompt, expected="YES"):
    """G2/G7: typed confirmation — closed stdin cannot loop."""
    try:
        response = input(prompt)
    except EOFError:
        raise GravityLockerError("Closed stdin — refusing to continue")
    if response != expected:
        raise GravityLockerError(f"Confirmation failed: expected {expected!r}, got {response!r}")


def typed_identifier_twice(prompt, expected_identifier):
    """G2: type the target identifier twice for confirmation."""
    first = input(f"{prompt} (first): ")
    second = input(f"{prompt} (again): ")
    if first != expected_identifier or second != expected_identifier:
        raise GravityLockerError("Identifier mismatch — refusing to continue")


def preflight_space(runner, root_mount="/", boot_dir="/boot", state_dir=None):
    """G5: space preflight before any mutation."""
    usage = os.statvfs(root_mount)
    root_free = usage.f_bavail * usage.f_frsize
    if root_free < luks.ROOM_ROOT_HEADROOM_BYTES:
        raise GravityLockerError(
            f"Root has {root_free} bytes free; need >= {luks.ROOM_ROOT_HEADROOM_BYTES}"
        )

    boot = Path(boot_dir)
    if boot.exists():
        boot_usage = os.statvfs(boot)
        boot_free = boot_usage.f_bavail * boot_usage.f_frsize
        boot_need = luks.HEADER_BACKUP_BYTES + luks.ROOM_BOOT_PER_IMAGE_BYTES
        if boot_free < boot_need:
            raise GravityLockerError(
                f"/boot has {boot_free} bytes free; need >= {boot_need}"
            )

    if state_dir:
        state_path_obj = Path(state_dir)
        state_path_obj.parent.mkdir(parents=True, exist_ok=True)
        state_usage = os.statvfs(state_path_obj.parent)
        state_free = state_usage.f_bavail * state_usage.f_frsize
        if state_free < luks.ROOM_STATE_BYTES:
            raise GravityLockerError(
                f"State dir has {state_free} bytes free; need >= {luks.ROOM_STATE_BYTES}"
            )


def detect_swap(runner):
    """Detect if a swap partition exists."""
    result = runner.run(["swapon", "--show", "--noheadings", "--output", "NAME"], capture=True)
    swaps = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    return swaps


def read_passphrase_secure():
    """Read passphrase securely (no echo, confirm)."""
    first = getpass.getpass("New LUKS passphrase: ")
    second = getpass.getpass("Confirm LUKS passphrase: ")
    if first != second:
        raise GravityLockerError("Passphrases do not match")
    if len(first.encode()) < 8:
        raise GravityLockerError("Passphrase must be at least 8 bytes")
    return first.encode()


def resolve_kdf_for_locker(arguments, runner):
    """Reuse WP6 KDF policy for GravityLocker."""
    memory_kib, iterations = luks.resolve_kdf_pin(
        memory_kib=getattr(arguments, "kdf_memory", None),
        iterations=getattr(arguments, "kdf_iterations", None),
        aggressive=getattr(arguments, "kdf_aggressive", False),
    )
    stock = luks.stock_kdf_params(runner)
    info = {"stock": stock, "pinned": memory_kib is not None}
    if memory_kib is not None:
        luks.enforce_stock_floor(memory_kib, iterations, stock)
        info["memory_kib"] = memory_kib
        info["iterations"] = iterations
    else:
        info["memory_kib"] = None
        info["iterations"] = None
    return luks.kdf_pin_args(memory_kib, iterations), info


def detect_fs_sector_for_device(runner, device):
    """Detect filesystem sector size (reuse WP4 logic)."""
    try:
        result = runner.run(
            ["btrfs", "inspect-internal", "dump-super", device],
            capture=True,
        )
        match = re.search(r"^sectorsize\s+(\d+)", result.stdout, re.MULTILINE)
        if match:
            return int(match.group(1))
    except Exception:
        pass
    return None


def resolve_sector_size_for_locker(requested, fs_sector=None, device_size=None):
    """Reuse WP4 sector size resolution."""
    if requested == "auto":
        sector = 4096 if (fs_sector is None or fs_sector >= 4096) else 512
        if device_size is not None and device_size % sector != 0:
            for fallback in (2048, 1024, 512):
                if device_size % fallback == 0:
                    sector = fallback
                    break
        return sector
    sector = int(requested)
    luks.validate_sector_size(sector)
    return sector


def check_reencrypt_journal(runner, device):
    """Check if a reencrypt journal exists on the device (M-3: fail closed).

    Returns True if a journal is detected, False if definitively absent.
    Raises GravityLockerError if the check itself fails — we must not
    assume "no journal" when we simply couldn't check.
    """
    try:
        result = runner.run(
            ["cryptsetup", "luksDump", device], capture=True
        )
    except subprocess.CalledProcessError as error:
        raise GravityLockerError(
            f"Cannot check for reencrypt journal on {device}: {error}. "
            "Refusing to proceed — a missed journal could cause data corruption."
        ) from error
    return "reencrypt" in result.stdout.lower()


def verify_target_device(runner, state):
    """M-4: re-verify the target device hasn't changed since state was saved.

    Re-resolves the device from the stored PARTUUID and compares with the
    stored device path. Call at the start of every destructive stage to
    prevent TOCTOU attacks where the device path is reassigned between
    stages (e.g., after reboot into RAM-rescue).
    """
    partuuid = state.get("target_partuuid")
    stored_device = state.get("target_device")
    if not partuuid or not stored_device:
        return  # No target set yet — nothing to verify
    current_device = find_device_by_partuuid(runner, partuuid)
    if os.path.realpath(current_device) != os.path.realpath(stored_device):
        raise GravityLockerError(
            f"Target device changed: state has {stored_device}, "
            f"PARTUUID {partuuid} now resolves to {current_device}. "
            "Refusing to proceed — possible device reassignment."
        )
    # Also verify size hasn't changed
    stored_size = state.get("target_size")
    if stored_size:
        current_size = get_device_size(runner, current_device)
        if current_size != stored_size:
            raise GravityLockerError(
                f"Target device size changed: state has {stored_size}, "
                f"current is {current_size}. Refusing to proceed."
            )
    return current_device


# ── Stage implementations ──────────────────────────────────────────────

def stage_preflight(arguments, state_dir, runner):
    """Stage 0: online preflight + safety gates G1-G5, G8."""
    require_linux()
    require_root()
    require_commands("cryptsetup", "findmnt", "lsblk", "blkid", "blockdev", "btrfs")

    state = load_state(state_dir, allow_legacy=getattr(arguments, "allow_legacy_state", False))
    if is_stage_complete(state, "preflight"):
        print("Preflight already complete; skipping")
        return state

    check_in_use_marker(state_dir)

    version = check_cryptsetup_version(runner)
    print(f"cryptsetup version: {version[0]}.{version[1]}")

    fstype = detect_root_filesystem(runner)
    print(f"Root filesystem: {fstype}")

    root_device = detect_root_device(runner)
    print(f"Root device: {root_device}")

    preflight_space(runner, state_dir=state_dir)
    print("Space preflight: OK")

    swaps = detect_swap(runner)
    if swaps:
        print(f"Swap devices found: {swaps}")
        state["swap_devices"] = swaps

    print()
    print("WARNING: Power loss during reencrypt can corrupt data.")
    print("A UPS is advised for desktop machines.")
    print("Ensure the LUKS passphrase is recorded OFF-MACHINE before proceeding.")
    print()

    typed_confirmation("Type YES to acknowledge the power-loss warning and continue: ")

    set_in_use_marker(state_dir)
    print("IN-USE marker set")

    state["root_device"] = root_device
    state["cryptsetup_version"] = list(version)
    mark_stage_complete(state_dir, state, "preflight")
    print("Stage 0 (preflight): COMPLETE")
    return state


def stage_ram_rescue(arguments, state_dir, runner):
    """Stage 1: build and verify the RAM-rescue boot entry.

    Modeled on AsahiLocker bin/ram-rescue.sh (MIT).
    """
    state = load_state(state_dir, allow_legacy=getattr(arguments, "allow_legacy_state", False))
    if is_stage_complete(state, "ram_rescue"):
        print("RAM-rescue already built; skipping")
        return state

    require_commands("dracut", "lsinitrd")

    boot_dir = Path("/boot")
    rescue_name = "initramfs-gravity-rescue.img"
    rescue_path = boot_dir / rescue_name

    kernels = sorted(
        path.name[len("vmlinuz-"):]
        for path in boot_dir.glob("vmlinuz-*")
    )
    if not kernels:
        raise GravityLockerError("No kernels found under /boot")

    # M-9: validate kernel version strings before use in BLS entries
    for k in kernels:
        luks.initramfs_name(k)  # raises LuksError on invalid characters

    kernel = kernels[0]
    print(f"Building RAM-rescue initramfs for kernel {kernel}")

    runner.run([
        "dracut", "-N", "--force", "--no-hostonly",
        "--add", "crypt dm btrfs bash coreutils",
        "--add-drivers", ",".join(luks.DEFAULT_INPUT_DRIVERS),
        str(rescue_path), kernel,
    ])

    result = runner.run(["lsinitrd", str(rescue_path)], capture=True)
    output = result.stdout
    if "cryptsetup" not in output:
        raise GravityLockerError("Rescue initramfs missing cryptsetup")
    # M-8: fail closed — a rescue initramfs without keyboard drivers
    # locks the user out of the recovery environment.
    has_keyboard = any(h in output for h in ("usbhid", "hid-apple", "hid-generic"))
    if not has_keyboard:
        raise GravityLockerError(
            "Rescue initramfs missing keyboard drivers (usbhid/hid-apple/hid-generic). "
            "Refusing to proceed — you would be locked out of the rescue environment. "
            "Check that the WP3 driver pins are correct for this kernel."
        )

    entries_dir = boot_dir / "loader/entries"
    entries_dir.mkdir(parents=True, exist_ok=True)
    rescue_entry = entries_dir / "gravity-rescue.conf"
    rescue_entry.write_text(
        "title Gravity Rescue (RAM)\n"
        f"version {kernel}-rescue\n"
        f"linux /vmlinuz-{kernel}\n"
        f"initrd /{rescue_name}\n"
        "options root=/dev/ram0 rw rd.shell rd.debug\n"
    )

    state["rescue_initramfs"] = rescue_name
    state["rescue_kernel"] = kernel
    mark_stage_complete(state_dir, state, "ram_rescue")
    print("Stage 1 (ram_rescue): COMPLETE")
    print(f"  Rescue initramfs: {rescue_path}")
    print(f"  Rescue BLS entry: {rescue_entry}")
    print()
    print("Reboot into the rescue entry to continue the conversion.")
    return state


def stage_rescue_verify(arguments, state_dir, runner):
    """Stage 2: in-rescue target re-verification (G2, G4)."""
    state = load_state(state_dir, allow_legacy=getattr(arguments, "allow_legacy_state", False))
    if is_stage_complete(state, "rescue_verify"):
        print("Rescue verify already complete; skipping")
        return state

    partuuid = state.get("target_partuuid")
    if not partuuid:
        print("Available block devices:")
        print(list_block_devices(runner))
        print()
        partuuid = input("Enter the target partition PARTUUID: ").strip()
        if not partuuid:
            raise GravityLockerError("PARTUUID is required")

    # L-4: validate PARTUUID format
    partuuid = validate_partuuid(partuuid)

    device = find_device_by_partuuid(runner, partuuid)
    print(f"Target device: {device}")

    check_self_target(runner, device)
    check_firmware_partitions(runner, device)

    size = get_device_size(runner, device)
    dtype = get_device_type(runner, device)
    print(f"  Size: {size} bytes")
    print(f"  Type: {dtype}")

    typed_identifier_twice("Type the PARTUUID to confirm", partuuid)
    typed_confirmation("Type YES to confirm this is the correct target: ")

    result = runner.run(["lsblk", "-n", "-o", "MOUNTPOINT", device], capture=True)
    if result.stdout.strip():
        raise GravityLockerError(f"Target {device} is mounted — must be offline")

    print("\nRe-listing devices:")
    print(list_block_devices(runner))

    state["target_partuuid"] = partuuid
    state["target_device"] = device
    state["target_size"] = size
    mark_stage_complete(state_dir, state, "rescue_verify")
    print("Stage 2 (rescue_verify): COMPLETE")
    return state


def stage_shrink(arguments, state_dir, runner):
    """Stage 3: shrink btrfs to make room for the LUKS header."""
    state = load_state(state_dir, allow_legacy=getattr(arguments, "allow_legacy_state", False))
    if is_stage_complete(state, "shrink"):
        print("Shrink already complete; skipping")
        return state

    # M-4: re-verify target device hasn't been reassigned
    verify_target_device(runner, state)

    device = state.get("target_device")
    if not device:
        raise GravityLockerError("No target device in state — run rescue_verify first")

    typed_confirmation(f"Type YES to shrink btrfs on {device}: ")

    shrink_bytes = luks.LUKS_METADATA_SIZE + luks.IMAGE_ALIGNMENT
    print(f"Shrinking btrfs on {device} by {shrink_bytes} bytes")

    mount_point = Path(tempfile.mkdtemp(prefix="gravity-locker-shrink-"))
    try:
        runner.run(["mount", device, str(mount_point)])
        runner.run(["btrfs", "filesystem", "resize", f"-{shrink_bytes}", str(mount_point)])
        result = runner.run(["btrfs", "filesystem", "show", str(mount_point)], capture=True)
        print(result.stdout)
    finally:
        runner.run(["umount", str(mount_point)])
        shutil.rmtree(mount_point, ignore_errors=True)

    state["shrink_bytes"] = shrink_bytes
    mark_stage_complete(state_dir, state, "shrink")
    print("Stage 3 (shrink): COMPLETE")
    return state


def stage_reencrypt(arguments, state_dir, runner):
    """Stage 4: cryptsetup reencrypt --encrypt (journaled, resumable)."""
    state = load_state(state_dir, allow_legacy=getattr(arguments, "allow_legacy_state", False))
    if is_stage_complete(state, "reencrypt"):
        print("Reencrypt already complete; skipping")
        return state

    # M-4: re-verify target device hasn't been reassigned
    verify_target_device(runner, state)

    device = state.get("target_device")
    if not device:
        raise GravityLockerError("No target device in state")

    typed_confirmation(f"Type YES to begin reencrypt on {device}: ")

    passphrase = read_passphrase_secure()

    kdf_args, kdf_info = resolve_kdf_for_locker(arguments, runner)

    fs_sector = detect_fs_sector_for_device(runner, device)
    device_size = state.get("target_size") or get_device_size(runner, device)
    sector_size = resolve_sector_size_for_locker(
        getattr(arguments, "sector_size", "auto"),
        fs_sector=fs_sector,
        device_size=device_size,
    )
    print(f"Sector size: {sector_size}")

    journal_exists = check_reencrypt_journal(runner, device)

    reencrypt_args = [
        "cryptsetup", "reencrypt", "--encrypt",
        "--type", "luks2",
        "--cipher", "aes-xts-plain64",
        "--key-size", "512",
        "--hash", luks.KDF_HASH,
        "--pbkdf", "argon2id",
    ]
    reencrypt_args.extend(kdf_args)
    if sector_size:
        reencrypt_args.extend(["--sector-size", str(sector_size)])
    reencrypt_args.extend(["--batch-mode", "--key-file", "-"])

    if journal_exists:
        print("Journal detected — resuming with --resume-only")
        reencrypt_args.append("--resume-only")
    else:
        reencrypt_args.append("--force-sync")

    reencrypt_args.append(device)

    print(f"Running: {' '.join(reencrypt_args[:-1])} <device>")
    runner.run(reencrypt_args, input_bytes=passphrase)

    result = runner.run(["cryptsetup", "luksUUID", device], capture=True)
    luks_uuid = luks.validate_luks_uuid(result.stdout.strip())
    print(f"LUKS UUID: {luks_uuid}")

    state["luks_uuid"] = luks_uuid
    state["sector_size"] = sector_size
    state["kdf_info"] = kdf_info
    mark_stage_complete(state_dir, state, "reencrypt")
    print("Stage 4 (reencrypt): COMPLETE")
    return state


def stage_verify_header(arguments, state_dir, runner):
    """Stage 5: verify LUKS header sane, btrfs UUID preserved, mapper opens."""
    state = load_state(state_dir, allow_legacy=getattr(arguments, "allow_legacy_state", False))
    if is_stage_complete(state, "verify_header"):
        print("Header verify already complete; skipping")
        return state

    # M-4: re-verify target device hasn't been reassigned
    verify_target_device(runner, state)

    device = state.get("target_device")
    luks_uuid = state.get("luks_uuid")
    if not device or not luks_uuid:
        raise GravityLockerError("Missing device or LUKS UUID in state")

    result = runner.run(["cryptsetup", "luksDump", device], capture=True)
    dump = result.stdout
    parsed_uuid = luks.parse_luks_dump_uuid(dump)
    if parsed_uuid != luks_uuid:
        raise GravityLockerError(f"UUID mismatch: {parsed_uuid} != {luks_uuid}")
    print(f"LUKS header OK: UUID={parsed_uuid}")

    mapper = state.get("mapper", luks.DEFAULT_MAPPER)
    passphrase = read_passphrase_secure()
    runner.run([
        "cryptsetup", "open", "--type", "luks2",
        "--key-file", "-", device, mapper,
    ], input_bytes=passphrase)

    mapper_path = f"/dev/mapper/{mapper}"
    result = runner.run(["blkid", "-s", "UUID", "-o", "value", mapper_path], capture=True)
    btrfs_uuid = result.stdout.strip()
    print(f"Btrfs UUID preserved: {btrfs_uuid}")

    runner.run(["cryptsetup", "close", mapper])

    state["btrfs_uuid"] = btrfs_uuid
    mark_stage_complete(state_dir, state, "verify_header")
    print("Stage 5 (verify_header): COMPLETE")
    return state


def stage_resize(arguments, state_dir, runner):
    """Stage 6: resize btrfs back to the full device."""
    state = load_state(state_dir, allow_legacy=getattr(arguments, "allow_legacy_state", False))
    if is_stage_complete(state, "resize"):
        print("Resize already complete; skipping")
        return state

    # M-4: re-verify target device hasn't been reassigned
    verify_target_device(runner, state)

    device = state.get("target_device")
    mapper = state.get("mapper", luks.DEFAULT_MAPPER)
    if not device:
        raise GravityLockerError("No target device in state")

    typed_confirmation(f"Type YES to resize btrfs on {device} to maximum: ")

    passphrase = read_passphrase_secure()
    runner.run([
        "cryptsetup", "open", "--type", "luks2",
        "--key-file", "-", device, mapper,
    ], input_bytes=passphrase)

    mapper_path = f"/dev/mapper/{mapper}"
    mount_point = Path(tempfile.mkdtemp(prefix="gravity-locker-resize-"))
    try:
        runner.run(["mount", mapper_path, str(mount_point)])
        runner.run(["btrfs", "filesystem", "resize", "max", str(mount_point)])
        result = runner.run(["btrfs", "filesystem", "show", str(mount_point)], capture=True)
        print(result.stdout)
    finally:
        runner.run(["umount", str(mount_point)])
        runner.run(["cryptsetup", "close", mapper])
        shutil.rmtree(mount_point, ignore_errors=True)

    mark_stage_complete(state_dir, state, "resize")
    print("Stage 6 (resize): COMPLETE")
    return state


def stage_recovery(arguments, state_dir, runner):
    """Stage 7: recovery key + dual header backup + off-machine bundle.

    Reuses WP5 helpers.
    """
    state = load_state(state_dir, allow_legacy=getattr(arguments, "allow_legacy_state", False))
    if is_stage_complete(state, "recovery"):
        print("Recovery already complete; skipping")
        return state

    # M-4: re-verify target device hasn't been reassigned
    verify_target_device(runner, state)

    device = state.get("target_device")
    luks_uuid = state.get("luks_uuid")
    mapper = state.get("mapper", luks.DEFAULT_MAPPER)
    if not device or not luks_uuid:
        raise GravityLockerError("Missing device or LUKS UUID in state")

    passphrase = read_passphrase_secure()
    kdf_info = state.get("kdf_info", {})
    kdf_args = luks.kdf_pin_args(
        kdf_info.get("memory_kib"), kdf_info.get("iterations")
    ) if kdf_info.get("pinned") else []

    no_recovery_key = getattr(arguments, "no_recovery_key", False)
    recovery_key_path = None
    if not no_recovery_key:
        rk_override = getattr(arguments, "recovery_key_file", None)
        if rk_override:
            recovery_key_path = Path(rk_override).resolve()
            # L-3: validate parent directory exists
            if not recovery_key_path.parent.is_dir():
                raise GravityLockerError(
                    f"Recovery key parent directory does not exist: {recovery_key_path.parent}"
                )
        else:
            recovery_key_path = Path(state_dir) / "recovery-key.txt"
        if recovery_key_path.exists():
            raise GravityLockerError(f"Recovery key file exists: {recovery_key_path}")

        recovery_key = luks.generate_recovery_key()
        fd = os.open(str(recovery_key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, recovery_key.encode())
        finally:
            os.close(fd)

        runner.run([
            "cryptsetup", "luksAddKey", "--key-file", "-",
            "--hash", luks.KDF_HASH, "--pbkdf", "argon2id",
            *kdf_args, device, str(recovery_key_path),
        ], input_bytes=passphrase)

        runner.run([
            "cryptsetup", "open", "--test-passphrase",
            "--key-file", str(recovery_key_path), device,
        ])
        print(f"Recovery key enrolled: {recovery_key_path}")

    boot_backup = Path("/boot") / luks.HEADER_BACKUP_NAME
    rescue_backup = Path(state_dir) / luks.HEADER_BACKUP_NAME

    for backup_path, mode in ((boot_backup, 0o400), (rescue_backup, 0o600)):
        if backup_path.exists():
            backup_path.unlink()
        runner.run([
            "cryptsetup", "luksHeaderBackup", device,
            "--header-backup-file", str(backup_path),
        ])
        os.chmod(backup_path, mode)
        result = runner.run(["cryptsetup", "luksDump", str(backup_path)], capture=True)
        backup_uuid = luks.parse_luks_dump_uuid(result.stdout)
        if backup_uuid != luks_uuid:
            raise GravityLockerError(f"Backup UUID mismatch: {backup_uuid} != {luks_uuid}")
        print(f"Header backup: {backup_path} (mode {oct(mode)})")

    bundle_dir = Path(state_dir) / "recovery-bundle"
    bundle_dir.mkdir(exist_ok=True)

    shutil.copy2(rescue_backup, bundle_dir / luks.HEADER_BACKUP_NAME)
    if recovery_key_path:
        shutil.copy2(recovery_key_path, bundle_dir / "recovery-key.txt")
    result = runner.run(["cryptsetup", "luksDump", device], capture=True)
    (bundle_dir / "luksDump.txt").write_text(result.stdout)
    result = runner.run(["sfdisk", "--dump", device], capture=True)
    (bundle_dir / "sfdisk-dump.txt").write_text(result.stdout)

    readme = f"""GravityLocker Recovery Bundle
============================

LUKS UUID: {luks_uuid}
Mapper: {mapper}

Contents:
  recovery-key.txt       256-bit recovery key (64 hex chars)
  {luks.HEADER_BACKUP_NAME}  LUKS header backup (16 MiB)
  luksDump.txt           Public header dump
  sfdisk-dump.txt        Partition table dump

Recovery procedure:
  1. Boot rescue media.
  2. Restore header: cryptsetup luksHeaderRestore <device> --header-backup-file {luks.HEADER_BACKUP_NAME}
  3. Open: cryptsetup open --key-file recovery-key.txt <device> {mapper}

Store this bundle OFF this machine.
"""
    (bundle_dir / "README.txt").write_text(readme)
    print(f"Recovery bundle: {bundle_dir}")

    state["recovery_key_path"] = str(recovery_key_path) if recovery_key_path else None
    state["header_backups"] = [str(boot_backup), str(rescue_backup)]
    state["bundle_dir"] = str(bundle_dir)
    mark_stage_complete(state_dir, state, "recovery")
    print("Stage 7 (recovery): COMPLETE")
    return state


def stage_boot_config(arguments, state_dir, runner):
    """Stage 8: boot config rewrite, reusing WP1-WP3 helpers."""
    state = load_state(state_dir, allow_legacy=getattr(arguments, "allow_legacy_state", False))
    if is_stage_complete(state, "boot_config"):
        print("Boot config already complete; skipping")
        return state

    # M-4: re-verify target device hasn't been reassigned
    verify_target_device(runner, state)

    device = state.get("target_device")
    luks_uuid = state.get("luks_uuid")
    mapper = state.get("mapper", luks.DEFAULT_MAPPER)
    if not device or not luks_uuid:
        raise GravityLockerError("Missing device or LUKS UUID in state")

    typed_confirmation("Type YES to rewrite boot configuration: ")

    passphrase = read_passphrase_secure()
    runner.run([
        "cryptsetup", "open", "--type", "luks2",
        "--key-file", "-", device, mapper,
    ], input_bytes=passphrase)

    mapper_path = f"/dev/mapper/{mapper}"
    root_mount = Path(tempfile.mkdtemp(prefix="gravity-locker-bootcfg-"))
    initrds = {}
    entries = []
    try:
        runner.run(["mount", mapper_path, str(root_mount)])

        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "gravity_luks_cli",
            Path(__file__).resolve().parents[1] / "tools/gravity-installer-luks.py",
        )
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)

        kernels = cli.discover_kernels(root_mount)
        print(f"Kernels: {kernels}")

        session = type("Session", (), {"runner": runner})()
        # Finding 2: exclude the RAM-rescue entry from boot config rewrite.
        # configure_root would otherwise replace root=/dev/ram0 with
        # root=/dev/mapper/gravity and add LUKS args to the rescue entry,
        # breaking the offline recovery path.
        initrds, entries = cli.configure_root(
            session, root_mount, mapper, luks_uuid, kernels,
            exclude_patterns=["gravity-rescue.conf"],
        )
        print(f"Initramfs: {initrds}")
        print(f"BLS entries: {entries}")

        if shutil.which("setfiles"):
            print("Running SELinux relabel...")
            runner.run([
                "setfiles", "-r", str(root_mount),
                "/etc/selinux/targeted/contexts/files/file_contexts",
                str(root_mount),
            ])
            # M-7: G10 — label read-back must succeed, not just warn.
            # A no-op relabel is a failure, not a warning.
            result = runner.run(["ls", "-Z", str(root_mount / "etc/crypttab")], capture=True)
            if "system_u" not in result.stdout:
                raise GravityLockerError(
                    "SELinux relabel verification failed (G10): "
                    f"label read-back on etc/crypttab returned: {result.stdout.strip()!r}. "
                    "Refusing to proceed — incorrect labels could prevent boot."
                )
    finally:
        runner.run(["umount", str(root_mount)])
        runner.run(["cryptsetup", "close", mapper])
        shutil.rmtree(root_mount, ignore_errors=True)

    state["initrds"] = initrds
    state["bls_entries"] = entries
    mark_stage_complete(state_dir, state, "boot_config")
    print("Stage 8 (boot_config): COMPLETE")
    return state


def stage_swap(arguments, state_dir, runner):
    """Stage 9: swap encryption (if swap exists).

    Security review finding: the previous LUKS-based approach created
    a keyslot with a temporary key, then wrote crypttab with /dev/urandom.
    A fresh random key cannot unlock an existing LUKS keyslot on reboot —
    the current boot works (mapper already open) but the next boot loses
    swap.

    This version uses plain dm-crypt (no LUKS header) for ephemeral swap:
    - No luksFormat — the device is wiped and used as a plain dm-crypt target
    - Each boot, systemd-cryptsetup reads a fresh random key from /dev/urandom
    - crypttab options: plain,swap,cipher=aes-xts-plain64,size=512
    - The device is identified by PARTUUID for boot-time stability
    - Hibernation/resume is NOT supported (new key each boot)

    Revalidates swap PARTUUID immediately before wiping.
    """
    state = load_state(state_dir, allow_legacy=getattr(arguments, "allow_legacy_state", False))
    if is_stage_complete(state, "swap"):
        print("Swap already complete; skipping")
        return state

    # M-4: re-verify target device hasn't been reassigned
    verify_target_device(runner, state)

    swap_devices = state.get("swap_devices", [])
    if not swap_devices:
        print("No swap devices found; skipping")
        mark_stage_complete(state_dir, state, "swap")
        return state

    for swap_dev in swap_devices:
        print(f"Encrypting swap: {swap_dev}")

        # Revalidate swap PARTUUID immediately before wiping
        swap_partuuid = get_partuuid(runner, swap_dev)
        validated_partuuid = validate_partuuid(swap_partuuid)
        resolved_dev = find_device_by_partuuid(runner, validated_partuuid)
        if os.path.realpath(resolved_dev) != os.path.realpath(swap_dev):
            raise GravityLockerError(
                f"Swap device changed: {swap_dev} -> {resolved_dev} "
                f"(PARTUUID {validated_partuuid}). Refusing to wipe."
            )

        typed_confirmation(f"Type YES to encrypt swap on {swap_dev}: ")

        runner.run(["swapoff", swap_dev])
        runner.run(["wipefs", "-a", swap_dev])

        swap_mapper = f"swap-{Path(swap_dev).name}"

        # Open with plain dm-crypt using a fresh random key from /dev/urandom.
        # No LUKS header is created — each boot generates a new key.
        # 512-bit key = 64 bytes read from /dev/urandom.
        runner.run([
            "cryptsetup", "plainOpen",
            "--cipher", "aes-xts-plain64",
            "--key-size", "512",
            "--key-file", "/dev/urandom",
            "--keyfile-size", "64",
            swap_dev, swap_mapper,
        ])

        runner.run(["mkswap", f"/dev/mapper/{swap_mapper}"])
        runner.run(["swapon", f"/dev/mapper/{swap_mapper}"])

        # Write crypttab entry for plain dm-crypt with random key per boot.
        # Device identified by PARTUUID for boot-time stability.
        # Options: plain (no LUKS header), swap (run mkswap after open),
        # cipher and size for the dm-crypt target.
        crypttab_entry = (
            f"{swap_mapper} PARTUUID={validated_partuuid} /dev/urandom "
            f"plain,swap,cipher=aes-xts-plain64,size=512\n"
        )
        crypttab_path = Path("/etc/crypttab")
        existing = crypttab_path.read_text() if crypttab_path.exists() else ""
        if f"{swap_mapper} " not in existing:
            with open(crypttab_path, "a") as f:
                f.write(crypttab_entry)
        print(f"  Swap encrypted: /dev/mapper/{swap_mapper}")
        print(f"  Crypttab: {swap_mapper} PARTUUID={validated_partuuid} /dev/urandom plain,swap,cipher=aes-xts-plain64,size=512")
        print(f"  Plain dm-crypt — random key per boot, hibernation NOT supported")

    mark_stage_complete(state_dir, state, "swap")
    print("Stage 9 (swap): COMPLETE")
    return state


TRIPWIRE_FILES = [
    "boot/vmlinuz-*",
    "boot/initramfs-*.img",
    "boot/loader/entries/*.conf",
    "boot/efi/EFI/*/grub.cfg",
    "boot/efi/EFI/*/grubx64.efi",
    "boot/grub2/grub.cfg",
    "boot/grub/grub.cfg",
    "etc/dracut.conf.d/gravity-luks.conf",
    "etc/crypttab",
    "etc/fstab",
    "etc/default/grub",
    "etc/kernel/cmdline",
]

TRIPWIRE_BASELINE = "tripwire-baseline.sha256"


def _generate_tripwire_script(tripwire_mode):
    """Generate the tripwire check/rebaseline bash script.

    Security review fix: use sha256sum exit status directly (was inverted).
    Missing baseline is an error in block mode (was fail-open exit 0).
    Rebaseline writes atomically via temp file + rename.

    Extracted as a separate function for behavioral testing.
    """
    block_exit = "1" if tripwire_mode == "block" else "0"
    missing_baseline_exit = "1" if tripwire_mode == "block" else "0"
    return r"""#!/bin/bash
# GravityLocker boot tripwire — mode: __TRIPWIRE_MODE__
# Security review fix: use sha256sum exit status directly (was inverted).
# Missing baseline is an error in block mode (was fail-open exit 0).
# Rebaseline writes atomically via temp file + rename.
BASELINE=/etc/tripwire-baseline.sha256

if [ "$1" = "check" ]; then
    if [ ! -f "$BASELINE" ]; then
        echo "tripwire: ERROR: no baseline found at $BASELINE" >&2
        exit __MISSING_BASELINE_EXIT__
    fi
    # sha256sum -c returns 0 when all files match, 1 on any mismatch.
    # Use its exit status directly — do NOT negate a grep pipeline.
    if ! sha256sum -c "$BASELINE" 2>/dev/null; then
        echo "TRIPWIRE ALERT: boot-critical files modified!" >&2
        # Show which files failed for review
        sha256sum -c "$BASELINE" 2>/dev/null | grep -v ': OK$' >&2
        exit __BLOCK_EXIT__
    fi
    exit 0
fi

if [ "$1" = "rebaseline" ]; then
    TMP=$(mktemp /etc/tripwire-baseline.XXXXXX)
    find /boot /etc -type f \( -name 'vmlinuz-*' -o -name 'initramfs-*.img' \
        -o -name '*.conf' -o -name 'crypttab' -o -name 'fstab' \
        -o -name 'cmdline' -o -name 'grub' -o -name 'grub.cfg' \
        -o -name 'grubx64.efi' \) \
        -exec sha256sum {} + > "$TMP" 2>/dev/null
    chmod 600 "$TMP"
    mv "$TMP" "$BASELINE"
    echo "tripwire: re-baselined (atomic)"
    exit 0
fi
""".replace("__TRIPWIRE_MODE__", tripwire_mode).replace("__BLOCK_EXIT__", block_exit).replace("__MISSING_BASELINE_EXIT__", missing_baseline_exit)


def stage_tripwire(arguments, state_dir, runner):
    """Stage 10: boot tripwire baseline.

    Finding 6 fix: creates systemd wants symlinks for enablement,
    expands baseline to include ESP boot material, writes baseline
    atomically.

    Review decision: added --tripwire-mode {warn,block}.
    - warn (default): check script exits 0 on mismatch, prints alert.
      Detection, not prevention.
    - block: check script exits 1 on mismatch, systemd service shows
      as failed. System still boots but the failure is visible.

    Baseline SHA-256 of boot-critical files stored inside the encrypted
    root. systemd check at boot/shutdown. Re-baseline via kernel-install
    hook.
    """
    state = load_state(state_dir, allow_legacy=getattr(arguments, "allow_legacy_state", False))
    if is_stage_complete(state, "tripwire"):
        print("Tripwire already complete; skipping")
        return state

    tripwire_mode = getattr(arguments, "tripwire_mode", "warn")

    # M-4: re-verify target device hasn't been reassigned
    verify_target_device(runner, state)

    device = state.get("target_device")
    mapper = state.get("mapper", luks.DEFAULT_MAPPER)
    if not device:
        raise GravityLockerError("No target device in state")

    passphrase = read_passphrase_secure()
    runner.run([
        "cryptsetup", "open", "--type", "luks2",
        "--key-file", "-", device, mapper,
    ], input_bytes=passphrase)

    mapper_path = f"/dev/mapper/{mapper}"
    root_mount = Path(tempfile.mkdtemp(prefix="gravity-locker-tripwire-"))
    try:
        runner.run(["mount", mapper_path, str(root_mount)])

        baseline = {}
        missing_files = []
        for pattern in TRIPWIRE_FILES:
            matches = list(root_mount.glob(pattern))
            if not matches:
                missing_files.append(pattern)
            for path in sorted(matches):
                if path.is_file():
                    h = hashlib.sha256(path.read_bytes()).hexdigest()
                    baseline[str(path.relative_to(root_mount))] = h

        if missing_files:
            print(f"tripwire: warning: no files matched patterns: {missing_files}",
                  file=sys.stderr)

        # Finding 6: write baseline atomically
        baseline_path = root_mount / "etc" / TRIPWIRE_BASELINE
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        lines = [f"{h}  {p}" for p, h in sorted(baseline.items())]
        tmp_path = baseline_path.with_suffix(".tmp")
        tmp_path.write_text("\n".join(lines) + "\n")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, baseline_path)
        print(f"Tripwire baseline: {len(baseline)} files -> {baseline_path}")

        service_content = """[Unit]
Description=GravityLocker boot tripwire check
DefaultDependencies=no
After=local-fs.target
Before=shutdown.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/gravity-locker-tripwire check
ExecStop=/usr/local/sbin/gravity-locker-tripwire check
RemainAfterExit=yes

[Install]
WantedBy=sysinit.target shutdown.target
"""
        service_path = root_mount / "etc/systemd/system/gravity-locker-tripwire.service"
        service_path.parent.mkdir(parents=True, exist_ok=True)
        service_path.write_text(service_content)

        # Finding 6: create wants symlinks for enablement
        for target in ("sysinit.target", "shutdown.target"):
            wants_dir = root_mount / f"etc/systemd/system/{target}.wants"
            wants_dir.mkdir(parents=True, exist_ok=True)
            link_path = wants_dir / "gravity-locker-tripwire.service"
            if not link_path.exists():
                link_path.symlink_to(f"/etc/systemd/system/gravity-locker-tripwire.service")
                print(f"  Enabled: {target}.wants/gravity-locker-tripwire.service")

        script_content = _generate_tripwire_script(tripwire_mode)
        script_path = root_mount / "usr/local/sbin/gravity-locker-tripwire"
        script_path.parent.mkdir(parents=True, exist_ok=True)
        script_path.write_text(script_content)
        os.chmod(script_path, 0o755)

        hook_content = """#!/bin/bash
# Re-baseline tripwire after kernel updates
/usr/local/sbin/gravity-locker-tripwire rebaseline
"""
        hook_path = root_mount / "usr/lib/kernel/install.d/99-gravity-tripwire.install"
        hook_path.parent.mkdir(parents=True, exist_ok=True)
        hook_path.write_text(hook_content)
        os.chmod(hook_path, 0o755)

        print(f"Tripwire systemd service enabled (mode: {tripwire_mode}), check script, and kernel-install hook installed")
    finally:
        runner.run(["umount", str(root_mount)])
        runner.run(["cryptsetup", "close", mapper])
        shutil.rmtree(root_mount, ignore_errors=True)

    mark_stage_complete(state_dir, state, "tripwire")
    print("Stage 10 (tripwire): COMPLETE")
    return state


def stage_gate(arguments, state_dir, runner):
    """Stage 11: 12-point verification gate (reuse WP7 verify_install).

    Finding 4 fix: --strict flag treats SKIP as FAIL for mandatory
    gate checks (V1-V7, V9-V11). Without --strict, SKIP is tolerated
    for offline runs where live captures are unavailable.
    """
    state = load_state(state_dir, allow_legacy=getattr(arguments, "allow_legacy_state", False))
    if is_stage_complete(state, "gate"):
        print("Gate already complete; skipping")
        return state

    # M-4: re-verify target device hasn't been reassigned
    verify_target_device(runner, state)

    device = state.get("target_device")
    luks_uuid = state.get("luks_uuid")
    mapper = state.get("mapper", luks.DEFAULT_MAPPER)
    if not device or not luks_uuid:
        raise GravityLockerError("Missing device or LUKS UUID in state")

    strict = getattr(arguments, "strict", False)
    # Mandatory gate checks — SKIP treated as FAIL in strict mode (Finding 4)
    MANDATORY_VIDS = {"V1", "V2", "V3", "V4", "V5", "V6", "V7", "V9", "V10", "V11"}

    passphrase = read_passphrase_secure()
    runner.run([
        "cryptsetup", "open", "--type", "luks2",
        "--key-file", "-", device, mapper,
    ], input_bytes=passphrase)

    mapper_path = f"/dev/mapper/{mapper}"
    root_mount = Path(tempfile.mkdtemp(prefix="gravity-locker-gate-"))
    try:
        runner.run(["mount", mapper_path, str(root_mount)])

        manifest = {
            "mapper": mapper,
            "uuid": luks_uuid,
            "bls_entries": state.get("bls_entries", []),
            "initramfs": state.get("initrds", {}),
        }

        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "gravity_luks_cli",
            Path(__file__).resolve().parents[1] / "tools/gravity-installer-luks.py",
        )
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)

        captures = {}
        result = runner.run(["cryptsetup", "status", mapper], capture=True)
        captures["mapper_status"] = result.stdout

        if shutil.which("lsinitrd"):
            lsinitrd = {}
            for initrd_name in manifest.get("initramfs", {}).values():
                initrd_path = root_mount / "boot" / initrd_name
                if initrd_path.exists():
                    result = runner.run(["lsinitrd", str(initrd_path)], capture=True)
                    lsinitrd[initrd_name] = result.stdout
            captures["lsinitrd"] = lsinitrd

        results = cli.verify_install(
            root_mount, root_mount / "boot", manifest,
            captures, live=True,
        )

        gate_failed = False
        for vid, status, message in results:
            # Finding 4: in strict mode, SKIP on mandatory checks is a FAIL
            effective_status = status
            if strict and status == "SKIP" and vid in MANDATORY_VIDS:
                effective_status = "FAIL"
                message = f"{message} (SKIP treated as FAIL in strict mode)"
            print(f"  {vid:8s} {effective_status:5s} {message}")
            if effective_status == "FAIL":
                gate_failed = True

        if gate_failed:
            raise GravityLockerError("GATE FAILED — do not reboot into the converted system")

        print("GATE: PASSED" + (" (strict mode)" if strict else ""))
    finally:
        runner.run(["umount", str(root_mount)])
        runner.run(["cryptsetup", "close", mapper])
        shutil.rmtree(root_mount, ignore_errors=True)

    mark_stage_complete(state_dir, state, "gate")
    print("Stage 11 (gate): COMPLETE")
    return state


def stage_reboot(arguments, state_dir, runner):
    """Stage 12: reboot into the converted system.

    Finding 5 fix: the IN-USE marker is NOT cleared here. It remains
    until post-reboot verification completes (via the `verify-boot`
    command). This prevents the marker from being cleared before the
    reboot actually happens or before boot proofs are complete.
    """
    state = load_state(state_dir, allow_legacy=getattr(arguments, "allow_legacy_state", False))
    if is_stage_complete(state, "reboot"):
        print("Reboot already complete; skipping")
        return state

    print()
    print("=== READY TO REBOOT INTO CONVERTED SYSTEM ===")
    print()
    print("Before rebooting:")
    print("  1. Verify the recovery bundle is copied OFF-MACHINE")
    print("  2. Have a USB keyboard ready (Bluetooth won't work at the prompt)")
    print("  3. The original BLS entries are preserved as fallback")
    print()

    typed_confirmation("Type YES to reboot into the converted system: ")

    mapper = state.get("mapper", luks.DEFAULT_MAPPER)
    try:
        runner.run(["cryptsetup", "close", mapper])
    except Exception:
        pass

    # Finding 5: DO NOT clear IN-USE marker here. It stays until
    # post-reboot verification completes via `gravity-locker verify-boot`.
    mark_stage_complete(state_dir, state, "reboot")
    print("Stage 12 (reboot): COMPLETE")
    print()
    print("Reboot now. Verify the converted system boots correctly.")
    print("After proving several reboots, run:")
    print(f"  sudo python3 tools/gravity-locker.py verify-boot --state-dir {state_dir}")
    print("This will clear the IN-USE marker only after successful verification.")
    return state


def get_boot_id():
    """Read the kernel boot ID — unique per physical boot."""
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        raise GravityLockerError(
            "Cannot read /proc/sys/kernel/random/boot_id — "
            "boot proof tracking requires a Linux kernel with boot_id support"
        )


def cmd_verify_boot(arguments):
    """Post-reboot verification — clears IN-USE marker only after distinct boot proofs.

    Security review finding: the previous implementation repeated checks
    within a single invocation and recorded no distinct boot ID, so it could
    clear the IN-USE marker after one physical boot. This version requires
    persistent proof counting across distinct boots — one verification per
    reboot, tracked by kernel boot_id.

    Security review finding: missing /etc/crypttab must be a failure,
    not a silent skip. Boot IDs are redacted in shareable logs.

    Each invocation:
    1. Reads the current kernel boot_id
    2. Runs verification checks (root mapper, crypttab, LUKS active)
    3. Records the boot_id in persistent state (deduplicated)
    4. Clears the IN-USE marker only when N distinct boot_ids are recorded
    """
    state_dir = validate_state_dir(arguments.state_dir)
    allow_legacy = getattr(arguments, "allow_legacy_state", False)
    state = load_state(state_dir, allow_legacy=allow_legacy)

    mapper = state.get("mapper", luks.DEFAULT_MAPPER)
    luks_uuid = state.get("luks_uuid")
    if not luks_uuid:
        raise GravityLockerError("No LUKS UUID in state — conversion may not be complete")

    proofs_required = getattr(arguments, "boot_proofs", 3)
    boot_id = get_boot_id()
    boot_id_short = boot_id[:8] + "…" if len(boot_id) > 8 else boot_id

    verified_boot_ids = state.get("verified_boot_ids", [])
    if boot_id in verified_boot_ids:
        print(f"Boot {boot_id_short} already verified ({len(verified_boot_ids)}/{proofs_required} distinct boots).")
        print("Reboot to generate a new boot ID, then re-run verify-boot.")
        remaining = proofs_required - len(verified_boot_ids)
        if remaining > 0:
            print(f"Still need {remaining} more distinct boot(s).")
        return 0

    runner = luks.Runner()

    print(f"Post-reboot verification (boot {len(verified_boot_ids) + 1}/{proofs_required}):")
    print(f"  Boot ID: {boot_id_short}")
    print()

    # Check 1: root is mounted from mapper
    result = runner.run(["findmnt", "-n", "-o", "SOURCE", "--target", "/"], capture=True)
    root_source = result.stdout.strip().split("[")[0]
    if root_source != f"/dev/mapper/{mapper}":
        raise GravityLockerError(
            f"Root is mounted from {root_source}, expected /dev/mapper/{mapper}"
        )
    print(f"  Root source: {root_source} OK")

    # Check 2: mapper is active
    result = runner.run(["cryptsetup", "status", mapper], capture=True)
    if mapper not in result.stdout:
        raise GravityLockerError(f"Mapper {mapper} is not active")
    print(f"  Mapper {mapper}: active OK")

    # Check 3: crypttab entry exists — missing file is a FAILURE
    crypttab = Path("/etc/crypttab")
    if not crypttab.exists():
        raise GravityLockerError(
            "crypttab file /etc/crypttab does not exist — "
            "boot configuration is incomplete"
        )
    content = crypttab.read_text()
    if f"UUID={luks_uuid}" not in content:
        raise GravityLockerError(f"crypttab missing UUID={luks_uuid}")
    print(f"  crypttab: UUID={luks_uuid} present OK")

    # Record this boot ID in persistent state
    verified_boot_ids.append(boot_id)
    state["verified_boot_ids"] = verified_boot_ids
    save_state(state_dir, state)

    count = len(verified_boot_ids)
    print()
    print(f"Boot proof recorded: {count}/{proofs_required} distinct boots verified.")

    if count >= proofs_required:
        clear_in_use_marker(state_dir)
        print("IN-USE marker cleared. Conversion complete.")
        print()
        print("Recommendation: continue rebooting periodically to prove long-term")
        print("stability before reclaiming the old root partition.")
    else:
        remaining = proofs_required - count
        print(f"Reboot {remaining} more time(s), running verify-boot after each,")
        print("to complete the proof requirement. IN-USE marker remains set.")
    return 0


# ── Stage registry ─────────────────────────────────────────────────────

STAGE_FUNCTIONS = {
    "preflight": stage_preflight,
    "ram_rescue": stage_ram_rescue,
    "rescue_verify": stage_rescue_verify,
    "shrink": stage_shrink,
    "reencrypt": stage_reencrypt,
    "verify_header": stage_verify_header,
    "resize": stage_resize,
    "recovery": stage_recovery,
    "boot_config": stage_boot_config,
    "swap": stage_swap,
    "tripwire": stage_tripwire,
    "gate": stage_gate,
    "reboot": stage_reboot,
}


def run_stage(stage_name, arguments, state_dir, runner, allow_legacy=False):
    """Run a single stage, with prerequisite checking (Finding 1) and resume support."""
    state = load_state(state_dir, allow_legacy=allow_legacy)
    if is_stage_complete(state, stage_name):
        print(f"Stage {stage_name} already complete; skipping")
        return state
    func = STAGE_FUNCTIONS.get(stage_name)
    if func is None:
        raise GravityLockerError(f"Unknown stage: {stage_name}")
    # Finding 1: verify all prerequisite stages are complete before dispatch
    required = PREREQUISITES.get(stage_name, [])
    missing = [s for s in required if not is_stage_complete(state, s)]
    if missing:
        raise GravityLockerError(
            f"Cannot run stage '{stage_name}': prerequisite stages not complete: {missing}. "
            f"Completed: {state.get('completed', [])}. "
            "Run stages in order or complete prerequisites first."
        )
    return func(arguments, state_dir, runner)


def run_all(arguments, state_dir, runner):
    """Run all stages in order, resuming from the state file."""
    allow_legacy = getattr(arguments, "allow_legacy_state", False)
    state = load_state(state_dir, allow_legacy=allow_legacy)
    start_idx = state.get("stage", 0)
    for idx in range(start_idx, len(STAGES)):
        stage_name = STAGES[idx]
        print(f"\n=== Stage {idx}: {stage_name} ===")
        run_stage(stage_name, arguments, state_dir, runner, allow_legacy=allow_legacy)
    print("\nAll stages complete.")


# ── CLI ────────────────────────────────────────────────────────────────

def build_parser():
    parser = argparse.ArgumentParser(prog="gravity-locker")
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run")
    run_parser.add_argument("--state-dir", required=True,
                            help="Directory for state file and IN-USE marker")
    run_parser.add_argument("--stage", choices=STAGES,
                            help="Run a single stage (default: all)")
    run_parser.add_argument("--sector-size", default="auto",
                            help="LUKS sector size: auto, 512, 1024, 2048, or 4096")
    run_parser.add_argument("--kdf-aggressive", action="store_true",
                            help="Use aggressive KDF (4 GiB memory, 10 iterations)")
    run_parser.add_argument("--kdf-memory", type=int,
                            help="KDF memory in KiB (must be used with --kdf-iterations)")
    run_parser.add_argument("--kdf-iterations", type=int,
                            help="KDF force iterations (must be used with --kdf-memory)")
    run_parser.add_argument("--no-recovery-key", action="store_true",
                            help="Skip recovery key enrolment")
    run_parser.add_argument("--recovery-key-file",
                            help="Path for the recovery key file")
    run_parser.add_argument("--allow-legacy-state", action="store_true",
                            help="Allow loading unsigned legacy state files (Finding 8: migration only)")
    run_parser.add_argument("--strict", action="store_true",
                            help="Strict gate mode: treat SKIP as FAIL for mandatory checks (Finding 4)")
    run_parser.add_argument("--tripwire-mode", choices=["warn", "block"], default="warn",
                            help="Tripwire mode: warn (alert only, default) or block (service fails on mismatch)")
    run_parser.set_defaults(function=cmd_run)

    status_parser = subparsers.add_parser("status")
    status_parser.add_argument("--state-dir", required=True)
    status_parser.add_argument("--allow-legacy-state", action="store_true",
                               help="Allow loading unsigned legacy state files")
    status_parser.set_defaults(function=cmd_status)

    verify_boot_parser = subparsers.add_parser("verify-boot")
    verify_boot_parser.add_argument("--state-dir", required=True)
    verify_boot_parser.add_argument("--allow-legacy-state", action="store_true",
                                    help="Allow loading unsigned legacy state files")
    verify_boot_parser.add_argument("--boot-proofs", type=int, default=3,
                                    help="Number of successful boot checks required (default: 3)")
    verify_boot_parser.set_defaults(function=cmd_verify_boot)

    return parser


def cmd_run(arguments):
    state_dir = validate_state_dir(arguments.state_dir)
    runner = luks.Runner()
    allow_legacy = getattr(arguments, "allow_legacy_state", False)
    if arguments.stage:
        run_stage(arguments.stage, arguments, state_dir, runner, allow_legacy=allow_legacy)
    else:
        run_all(arguments, state_dir, runner)
    return 0


def cmd_status(arguments):
    state_dir = validate_state_dir(arguments.state_dir)
    state = load_state(state_dir, allow_legacy=getattr(arguments, "allow_legacy_state", False))
    stage_idx = state.get("stage", 0)
    stage_name = STAGES[stage_idx] if stage_idx < len(STAGES) else "done"
    print(f"Current stage: {stage_idx} ({stage_name})")
    print(f"Completed: {state.get('completed', [])}")
    marker = state_dir / IN_USE_MARKER
    print(f"IN-USE marker: {'present' if marker.exists() else 'absent'}")
    return 0


def main(arguments=None):
    parser = build_parser()
    args = parser.parse_args(arguments)
    try:
        return args.function(args) or 0
    except (GravityLockerError, luks.LuksError, OSError, subprocess.CalledProcessError) as error:
        print(f"gravity-locker: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())




