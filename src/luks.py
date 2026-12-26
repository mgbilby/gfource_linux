# SPDX-License-Identifier: MIT
# Cmdline-merge and dracut-conf logic adapted from AsahiLocker
# (https://github.com/doug445/AsahiLocker @ 0407d7b), MIT License,
# Copyright (c) 2026 William MacKinnon. Provenance:
# docs/luks-image-preparation.md.
# USB/HID driver guidance: AsahiLinux/asahi-scripts PR #79 (MIT,
# Copyright The Asahi Linux Contributors). Full notices: CREDITS.md and licenses/.
import logging
import os
import re
import secrets
import shlex
import subprocess
import uuid

LUKS_PARTITION_GUID = "CA7D7CCB-63ED-4C53-861C-1742536059CC"
LUKS_METADATA_SIZE = 16 * 1024 * 1024
IMAGE_ALIGNMENT = 4 * 1024 * 1024
DEFAULT_MAPPER = "gravity"
DEFAULT_CRYPTTAB_OPTIONS = ("discard", "x-initrd.attach")
MAPPER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}")

# WP4: sector size + room preflight constants (adapted from AsahiLocker, MIT)
SECTOR_SIZES = (512, 1024, 2048, 4096)
HEADER_BACKUP_NAME = "luks-header-backup.img"
HEADER_BACKUP_BYTES = 16 * 1024 * 1024  # cryptsetup luksHeaderBackup output is exactly 16 MiB
ROOM_ROOT_HEADROOM_BYTES = 256 * 1024 * 1024
ROOM_STATE_BYTES = 32 * 1024 * 1024
ROOM_BOOT_SLACK_BYTES = 8 * 1024 * 1024
ROOM_BOOT_PER_IMAGE_BYTES = 4 * 1024 * 1024

# WP5: recovery key constants
RECOVERY_KEY_BYTES = 32  # 256-bit, rendered as 64 hex chars

# WP6: KDF policy constants (adapted from AsahiLocker, MIT)
KDF_HASH = "sha512"
KDF_AGGRESSIVE_MEMORY_KIB = 4194304  # 4 GiB
KDF_AGGRESSIVE_ITERATIONS = 10
KDF_FLOOR_MEMORY_KIB = 1048576  # 1 GiB
KDF_FLOOR_ITERATIONS = 9
KDF_BENCHMARK_MS = 2000
KDF_BENCHMARK_SAMPLES = 3


class LuksError(Exception):
    pass


def validate_mapper_name(name):
    if not isinstance(name, str) or not MAPPER_RE.fullmatch(name) or name in (".", ".."):
        raise LuksError(f"Invalid LUKS mapper name: {name!r}")
    return name


def validate_luks_uuid(value):
    try:
        return str(uuid.UUID(value))
    except (ValueError, AttributeError, TypeError) as error:
        raise LuksError(f"Invalid LUKS UUID: {value!r}") from error


def mapper_path(name):
    return f"/dev/mapper/{validate_mapper_name(name)}"


def validate_luks_partition(part):
    if part.get("type", "").lower() != "luks":
        return
    if not part.get("image"):
        raise LuksError("LUKS partitions require a prebuilt encrypted image")
    for key in ("format", "source", "copy_firmware", "copy_installer_data"):
        if part.get(key):
            raise LuksError(f"LUKS partitions cannot use {key}; macOS cannot mount them")
    metadata = part.get("luks")
    if not isinstance(metadata, dict):
        raise LuksError("LUKS partitions require luks metadata")
    validate_mapper_name(metadata.get("mapper"))
    validate_luks_uuid(metadata.get("uuid"))
    options = metadata.get("crypttab_options", DEFAULT_CRYPTTAB_OPTIONS)
    if isinstance(options, str):
        options = tuple(options.split(","))
    validate_crypttab_options(options)


def validate_template(template):
    for part in template.get("partitions", []):
        validate_luks_partition(part)


def validate_crypttab_options(options):
    if not options:
        raise LuksError("crypttab options cannot be empty")
    for option in options:
        if not option or re.search(r"[\s,]", option):
            raise LuksError(f"Invalid crypttab option: {option!r}")
    return tuple(options)


def crypttab_line(mapper, luks_uuid, key_file="none", options=DEFAULT_CRYPTTAB_OPTIONS):
    validate_mapper_name(mapper)
    luks_uuid = validate_luks_uuid(luks_uuid)
    options = validate_crypttab_options(options)
    if not key_file or re.search(r"\s", key_file):
        raise LuksError(f"Invalid crypttab key file: {key_file!r}")
    return f"{mapper} UUID={luks_uuid} {key_file} {','.join(options)}\n"


def _join_lines(lines, trailing_newline):
    result = "\n".join(lines)
    if trailing_newline:
        result += "\n"
    return result


def update_crypttab(content, mapper, luks_uuid, key_file="none", options=DEFAULT_CRYPTTAB_OPTIONS):
    validate_mapper_name(mapper)
    entry = crypttab_line(mapper, luks_uuid, key_file, options).rstrip("\n")
    lines = content.splitlines()
    found = 0
    for index, line in enumerate(lines):
        fields = line.split()
        if fields and not fields[0].startswith("#") and fields[0] == mapper:
            found += 1
            lines[index] = entry
    if found > 1:
        raise LuksError(f"Multiple crypttab entries found for {mapper}")
    if not found:
        lines.append(entry)
    return _join_lines(lines, True)


def update_fstab(content, mapper, mountpoints=("/",), subvolumes=None):
    destination = mapper_path(mapper)
    subvolumes = subvolumes or {}
    lines = content.splitlines()
    found = {mountpoint: 0 for mountpoint in mountpoints}
    for index, line in enumerate(lines):
        fields = line.split()
        if len(fields) < 2 or fields[0].startswith("#") or fields[1] not in found:
            continue
        mountpoint = fields[1]
        found[mountpoint] += 1
        fields[0] = destination
        if mountpoint in subvolumes and subvolumes[mountpoint]:
            while len(fields) < 4:
                fields.append("defaults")
            options = [option for option in fields[3].split(",") if option and not option.startswith("subvol=")]
            options.append(f"subvol={subvolumes[mountpoint]}")
            fields[3] = ",".join(options)
        lines[index] = " ".join(fields)
    missing = [mountpoint for mountpoint, count in found.items() if count != 1]
    if missing:
        raise LuksError(f"Expected exactly one fstab entry for each of {missing}")
    return _join_lines(lines, True)


def luks_boot_args(mapper, luks_uuid):
    """The pinned rd.luks.* argument pair for our container.

    Both args use the plain UUID form, matching dracut's documented
    convention and AsahiLocker exactly (user ruling via mailbox 0012,
    decision 1). The matcher accepts both plain and luks-<UUID> forms,
    so existing entries normalize cleanly on rerun.
    """
    validate_mapper_name(mapper)
    luks_uuid = validate_luks_uuid(luks_uuid)
    return [f"rd.luks.uuid={luks_uuid}", f"rd.luks.name={luks_uuid}={mapper}"]


def _is_our_luks_arg(argument, luks_uuid):
    """True when an rd.luks.* word refers to OUR container, matched by UUID.

    Adapted from AsahiLocker's luks_word_ours (MIT): the UUID part is
    compared after stripping an optional luks- prefix, so args about other
    containers (multi-install) are never treated as ours.
    """
    if not argument.startswith(("rd.luks.uuid=", "rd.luks.name=")):
        return False
    value = argument.split("=", 1)[1].split("=", 1)[0]
    if value.startswith("luks-"):
        value = value[len("luks-"):]
    return value == luks_uuid


def merge_luks_args(arguments, mapper, luks_uuid):
    """Idempotently pin our LUKS args on a kernel command line.

    Adapted from AsahiLocker's merge_luks_args (MIT): rd.luks.* words about
    OUR container (matched by UUID) are replaced with the pinned pair;
    words about other containers and all other words are preserved, so
    multi-install cmdlines keep working. A line that is already correct is
    returned unchanged.
    """
    wanted = luks_boot_args(mapper, luks_uuid)
    luks_uuid = validate_luks_uuid(luks_uuid)
    kept, ours = [], []
    for argument in arguments:
        if _is_our_luks_arg(argument, luks_uuid):
            ours.append(argument)
        else:
            kept.append(argument)
    if sorted(ours) == sorted(wanted):
        return list(arguments)
    return kept + wanted


def merge_boot_arguments(arguments, mapper, luks_uuid):
    """Pin root= and the LUKS arg pair on a kernel command line."""
    destination = mapper_path(mapper)
    updated = []
    root_found = False
    for argument in arguments:
        if argument.startswith("root="):
            if not root_found:
                updated.append(f"root={destination}")
                root_found = True
        else:
            updated.append(argument)
    if not root_found:
        updated.append(f"root={destination}")
    return merge_luks_args(updated, mapper, luks_uuid)


def update_bls_entry(content, mapper, luks_uuid, initrd=None, version_suffix=None):
    luks_uuid = validate_luks_uuid(luks_uuid)
    lines = content.splitlines()
    option_indexes = [index for index, line in enumerate(lines) if line.startswith("options ")]
    if len(option_indexes) != 1:
        raise LuksError("Expected exactly one BLS options line")
    option_index = option_indexes[0]
    arguments = shlex.split(lines[option_index][len("options "):])
    merged = merge_boot_arguments(arguments, mapper, luks_uuid)
    lines[option_index] = "options " + shlex.join(merged)
    if initrd:
        initrd_indexes = [index for index, line in enumerate(lines) if line.startswith("initrd ")]
        candidates = [index for index in initrd_indexes if "initramfs" in lines[index]]
        if not candidates and initrd_indexes:
            candidates = initrd_indexes[:1]
        if not candidates:
            raise LuksError("Expected a BLS initrd line")
        index = candidates[0]
        prefix = "/boot/" if lines[index].split()[1].startswith("/boot/") else "/"
        lines[index] = f"initrd {prefix}{initrd}"
    if version_suffix:
        for index, line in enumerate(lines):
            if line.startswith("version ") and not line.endswith(version_suffix):
                lines[index] = line + version_suffix
                break
    return _join_lines(lines, True)


GRUB_CMDLINE_RE = re.compile(r"^(GRUB_CMDLINE_LINUX(?:_DEFAULT)?)=(.*)$")


def update_kernel_cmdline(content, mapper, luks_uuid):
    """Update /etc/kernel/cmdline (a single line of kernel arguments).

    The file is the kernel-install source of truth for future BLS entries;
    leaving it stale means the NEXT kernel update boots without LUKS args.
    """
    arguments = shlex.split(content.strip())
    merged = merge_boot_arguments(arguments, mapper, luks_uuid)
    return shlex.join(merged) + "\n"


def update_default_grub(content, mapper, luks_uuid):
    """Update GRUB_CMDLINE_LINUX[_DEFAULT] in /etc/default/grub.

    Adapted from AsahiLocker (MIT): plain Fedora ships GRUB_CMDLINE_LINUX,
    Fedora Asahi Remix ships GRUB_CMDLINE_LINUX_DEFAULT — every present
    variable is updated; when none exists, GRUB_CMDLINE_LINUX is appended
    with the pinned LUKS args. Unquoted values or values that cannot be
    re-emitted safely fail closed.
    """
    lines = content.splitlines()
    found = 0
    for index, line in enumerate(lines):
        match = GRUB_CMDLINE_RE.match(line)
        if not match:
            continue
        found += 1
        variable, value = match.groups()
        value = value.strip()
        if len(value) < 2 or value[0] not in ("'", '"') or value[-1] != value[0]:
            raise LuksError(f"Unquoted {variable} value in /etc/default/grub")
        quote = value[0]
        arguments = shlex.split(value[1:-1])
        merged = merge_boot_arguments(arguments, mapper, luks_uuid)
        rendered = shlex.join(merged)
        if any(character in rendered for character in ("'", '"', "\\", "$", "`")):
            raise LuksError(f"Unsafe characters in {variable} arguments")
        lines[index] = f"{variable}={quote}{rendered}{quote}"
    if not found:
        args = " ".join(luks_boot_args(mapper, luks_uuid))
        lines.append(f'GRUB_CMDLINE_LINUX="{args}"')
    return _join_lines(lines, True)


DRACUT_MODULES = ("crypt", "dm", "btrfs")
DEFAULT_INPUT_DRIVERS = (
    "dm-crypt",
    # USB host controller drivers (Apple Silicon)
    "dwc3-apple", "reset-apple-cio", "thunderbolt_apple", "sn201202x",
    # HID class drivers — without these the prompt appears but you cannot
    # type (user ruling via mailbox 0012, decision 5b)
    "usbhid", "hid-apple", "hid-generic", "dockchannel-hid",
)
DRIVER_RE = re.compile(r"[A-Za-z0-9_.+-]+")


def dracut_conf_text(drivers=None):
    """Render /etc/dracut.conf.d/gravity-luks.conf.

    Module and driver pins adapted from AsahiLocker's 99-luks.conf (MIT,
    William MacKinnon 2026; USB driver list from asahi-scripts PR #79).
    Since kernel 7.2 the Apple device trees link every USB-C port to a
    Thunderbolt node, so without these drivers an external keyboard is
    dead at the LUKS passphrase prompt. add_drivers only warns when a
    name is builtin or absent, so pinning is safe on any kernel.
    """
    drivers = DEFAULT_INPUT_DRIVERS if drivers is None else tuple(drivers)
    if not drivers:
        raise LuksError("Input driver list cannot be empty")
    for name in (*DRACUT_MODULES, *drivers):
        if not DRIVER_RE.fullmatch(name):
            raise LuksError(f"Invalid dracut module/driver name: {name!r}")
    return (
        "# Written by gravity-luks — pin LUKS unlock support and input\n"
        "# drivers into every generated initramfs. Logic adapted from\n"
        "# AsahiLocker (MIT); see docs/luks-image-preparation.md.\n"
        f'add_dracutmodules+=" {" ".join(DRACUT_MODULES)} "\n'
        f'add_drivers+=" {" ".join(drivers)} "\n'
    )


def validate_sector_size(size):
    """Validate a LUKS sector size against the allowed set."""
    if size not in SECTOR_SIZES:
        raise LuksError(f"Invalid sector size: {size!r} (must be one of {SECTOR_SIZES})")
    return size


def generate_recovery_key():
    """Generate a 256-bit recovery key as 64 lowercase hex chars (no trailing newline).

    Byte-match what a human would type; adapted from AsahiLocker (MIT).
    """
    return secrets.token_hex(RECOVERY_KEY_BYTES)


def resolve_kdf_pin(memory_kib=None, iterations=None, aggressive=False):
    """Resolve KDF pin arguments to (memory_kib, iterations) or (None, None).

    Rules:
    - aggressive=True overrides everything (4 GiB x10)
    - memory and iterations must both be set or both be None
    - explicit pins must meet the floor (>= 1 GiB AND >= 9 iterations)
    - returns (None, None) for "use cryptsetup benchmark default"
    """
    if aggressive:
        if memory_kib is not None or iterations is not None:
            raise LuksError("--kdf-aggressive conflicts with --kdf-memory/--kdf-iterations")
        return (KDF_AGGRESSIVE_MEMORY_KIB, KDF_AGGRESSIVE_ITERATIONS)
    if (memory_kib is None) != (iterations is None):
        raise LuksError("--kdf-memory and --kdf-iterations must be used together")
    if memory_kib is None:
        return (None, None)
    if memory_kib < KDF_FLOOR_MEMORY_KIB or iterations < KDF_FLOOR_ITERATIONS:
        raise LuksError(
            f"KDF pin below floor: memory={memory_kib} KiB (min {KDF_FLOOR_MEMORY_KIB}), "
            f"iterations={iterations} (min {KDF_FLOOR_ITERATIONS})"
        )
    return (memory_kib, iterations)


def kdf_pin_args(memory_kib, iterations):
    """Render KDF pin as cryptsetup argument list, or [] for benchmark default."""
    if memory_kib is None or iterations is None:
        return []
    return [
        "--pbkdf-memory", str(memory_kib),
        "--pbkdf-force-iterations", str(iterations),
    ]


def luks_format_args(device, kdf_args=(), sector_size=None):
    """Build the cryptsetup luksFormat argument list (pure function).

    Order: luksFormat --type luks2 --cipher aes-xts-plain64 --key-size 512
    --hash sha512 --pbkdf argon2id [kdf_args...] [--sector-size N]
    --batch-mode --key-file - <device>
    """
    arguments = [
        "cryptsetup", "luksFormat", "--type", "luks2",
        "--cipher", "aes-xts-plain64", "--key-size", "512",
        "--hash", KDF_HASH, "--pbkdf", "argon2id",
    ]
    arguments.extend(kdf_args)
    if sector_size is not None:
        arguments.extend(["--sector-size", str(validate_sector_size(sector_size))])
    arguments.extend(["--batch-mode", "--key-file", "-", device])
    return arguments


_BENCHMARK_RE = re.compile(r"(\d+)\s+iterations?,\s*(\d+)\s+memory")


def parse_benchmark_argon2(output):
    """Parse cryptsetup benchmark output for the argon2id line.

    Returns (iterations, memory_kib) or None if not found.
    Format: 'argon2id      4 iterations, 823112 memory, 4 parallel threads (CPUs) for 256-bit key (requested 2000 ms time)'
    """
    for line in output.splitlines():
        if line.strip().startswith("argon2id"):
            match = _BENCHMARK_RE.search(line)
            if match:
                return (int(match.group(1)), int(match.group(2)))
    return None


def stock_kdf_params(runner, samples=KDF_BENCHMARK_SAMPLES):
    """Run cryptsetup benchmark and return the lowest-work argon2id (iterations, memory_kib).

    Adapted from AsahiLocker's stock KDF guard (MIT): take the lowest
    work (iterations x memory) across samples. Returns None if benchmark
    is unusable.
    """
    best = None
    for _ in range(samples):
        try:
            result = runner.run(
                ["cryptsetup", "benchmark", "--pbkdf", "argon2id"],
                capture=True,
            )
            parsed = parse_benchmark_argon2(result.stdout)
            if parsed is None:
                continue
            iterations, memory_kib = parsed
            work = iterations * memory_kib
            if best is None or work < best[0] * best[1]:
                best = (iterations, memory_kib)
        except Exception:
            continue
    return best


def enforce_stock_floor(memory_kib, iterations, stock):
    """Refuse a KDF pin weaker than the stock benchmark default.

    Adapted from AsahiLocker (MIT): if the requested work (mem x iter)
    is less than the stock work, refuse. stock=None means benchmark was
    unusable; skip the guard with a warning (M-2).
    """
    if stock is None:
        import sys
        print(
            "luks: warning: cryptsetup benchmark unusable — stock KDF floor "
            "guard skipped. Absolute floor (1 GiB x9) still enforced.",
            file=sys.stderr,
        )
        return  # benchmark unusable; skip guard with warning
    stock_iterations, stock_memory = stock
    if memory_kib * iterations < stock_memory * stock_iterations:
        raise LuksError(
            f"KDF pin weaker than cryptsetup default: "
            f"requested {memory_kib} KiB x{iterations} = {memory_kib * iterations}, "
            f"stock {stock_memory} KiB x{stock_iterations} = {stock_memory * stock_iterations}"
        )


def kdf_estimate_unlock_ms(memory_kib, iterations, stock):
    """Estimate unlock time in ms relative to the 2000ms benchmark target."""
    if stock is None:
        return None
    stock_iterations, stock_memory = stock
    if stock_memory * stock_iterations == 0:
        return None
    return int(KDF_BENCHMARK_MS * (iterations * memory_kib) / (stock_iterations * stock_memory))


_LUKS_DUMP_UUID_RE = re.compile(r"UUID:\s*([0-9a-fA-F-]{36})")
_LUKS_DUMP_SECTOR_RE = re.compile(r"sector:\s*(\d+)")


def parse_luks_dump_uuid(output):
    """Extract the volume UUID from cryptsetup luksDump output."""
    match = _LUKS_DUMP_UUID_RE.search(output)
    if not match:
        raise LuksError("Could not parse UUID from luksDump output")
    return validate_luks_uuid(match.group(1))


def parse_luks_dump_sector(output):
    """Extract the sector size from cryptsetup luksDump output, or None."""
    match = _LUKS_DUMP_SECTOR_RE.search(output)
    return int(match.group(1)) if match else None


def encrypted_image_size(source_size):
    if source_size <= 0 or source_size % (4 * 1024) != 0:
        raise LuksError("Source image size must be a positive multiple of 4 KiB")
    return ((source_size + LUKS_METADATA_SIZE + IMAGE_ALIGNMENT - 1) // IMAGE_ALIGNMENT) * IMAGE_ALIGNMENT


def initramfs_name(kernel_version):
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+", kernel_version):
        raise LuksError(f"Invalid kernel version: {kernel_version!r}")
    return f"initramfs-{kernel_version}-luks.img"


class Runner:
    # Arguments that may contain sensitive file paths — redacted from logs.
    _SENSITIVE_ARG_PATTERNS = (
        "--key-file", "--header-backup-file", "--recovery-key-file",
        "--state-dir", "if=", "of=",
    )

    @staticmethod
    def _redact_args(arguments):
        """Redact sensitive file paths from argument lists before logging (M-1).

        Secrets are never passed as argv (always via stdin), but file paths
        like recovery key locations and state directories should not appear
        in aggregated logs.
        """
        redacted = []
        skip_next = False
        for arg in arguments:
            if skip_next:
                redacted.append("<redacted>")
                skip_next = False
                continue
            if any(arg.startswith(p) for p in Runner._SENSITIVE_ARG_PATTERNS):
                if "=" in arg:
                    key, _, _ = arg.partition("=")
                    redacted.append(f"{key}=<redacted>")
                else:
                    redacted.append(arg)
                    skip_next = True
                continue
            # Redact absolute paths that look like key/state files
            if arg.startswith("/") and any(
                s in arg for s in ("recovery-key", "state", ".key", "passphrase")
            ):
                redacted.append("<redacted-path>")
                continue
            redacted.append(arg)
        return redacted

    def run(self, arguments, input_bytes=None, capture=False, env=None):
        logging.info("Running %s", self._redact_args(arguments))
        kwargs = {"check": True, "env": env}
        if input_bytes is not None:
            kwargs["input"] = input_bytes
        if capture:
            kwargs.update({"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "text": True})
        return subprocess.run(arguments, **kwargs)

    def create_luks(self, device, mapper, passphrase, kdf_args=(), sector_size=None):
        validate_mapper_name(mapper)
        if not isinstance(passphrase, bytes) or len(passphrase) < 8:
            raise LuksError("LUKS passphrase must contain at least 8 bytes")
        self.run(luks_format_args(device, kdf_args, sector_size), input_bytes=passphrase)
        self.open_luks(device, mapper, passphrase)
        self.run(["cryptsetup", "refresh", "--allow-discards", mapper])
        result = self.run(["cryptsetup", "luksUUID", device], capture=True)
        return validate_luks_uuid(result.stdout.strip())

    def add_recovery_key(self, device, key_file, passphrase, kdf_args=()):
        """Enrol a recovery key file into a keyslot (WP5).

        Adapted from AsahiLocker (MIT): the recovery key is added with
        the same KDF hardening as the primary passphrase.
        """
        arguments = [
            "cryptsetup", "luksAddKey", "--key-file", "-",
            "--hash", KDF_HASH, "--pbkdf", "argon2id",
        ]
        arguments.extend(kdf_args)
        arguments.extend([device, key_file])
        self.run(arguments, input_bytes=passphrase)

    def header_backup(self, device, path):
        """Save a LUKS header backup, removing any stale file first (WP5).

        cryptsetup refuses to overwrite; adapted from AsahiLocker (MIT).
        """
        path = str(path)
        if os.path.exists(path):
            os.remove(path)
        self.run([
            "cryptsetup", "luksHeaderBackup", device,
            "--header-backup-file", path,
        ])

    def verify_header_backup(self, path, expected_uuid):
        """Verify a header backup is readable and matches the volume UUID (WP5)."""
        result = self.run(["cryptsetup", "luksDump", str(path)], capture=True)
        actual_uuid = parse_luks_dump_uuid(result.stdout)
        if actual_uuid != validate_luks_uuid(expected_uuid):
            raise LuksError(
                f"Header backup UUID mismatch: {actual_uuid} != {expected_uuid}"
            )
        return True

    def test_passphrase(self, device, key_file):
        """Test that a key file opens the volume without modifying state (WP5)."""
        self.run([
            "cryptsetup", "open", "--test-passphrase",
            "--key-file", str(key_file), str(device),
        ])

    def open_luks(self, device, mapper, passphrase):
        validate_mapper_name(mapper)
        if not isinstance(passphrase, bytes) or len(passphrase) < 8:
            raise LuksError("LUKS passphrase must contain at least 8 bytes")
        self.run([
            "cryptsetup", "open", "--type", "luks2", "--key-file", "-", device, mapper,
        ], input_bytes=passphrase)

    def close_luks(self, mapper):
        self.run(["cryptsetup", "close", validate_mapper_name(mapper)])

    def format_filesystem(self, mapper, filesystem="btrfs", label=DEFAULT_MAPPER):
        destination = mapper_path(mapper)
        if filesystem == "btrfs":
            arguments = ["mkfs.btrfs", "-L", label, destination]
        elif filesystem == "ext4":
            arguments = ["mkfs.ext4", "-L", label, destination]
        else:
            raise LuksError(f"Unsupported filesystem: {filesystem}")
        self.run(arguments)

    def copy_image(self, source, mapper):
        # L-6: dd argument parsing breaks on = in paths
        if "=" in str(source):
            raise LuksError(f"Source path contains '=' which breaks dd argument parsing: {source}")
        self.run([
            "dd", f"if={source}", f"of={mapper_path(mapper)}",
            "bs=4M", "conv=fsync", "status=none",
        ])

    def generate_initramfs(self, sysroot, kernel_version, initrd):
        initramfs_name(kernel_version)
        environment = os.environ.copy()
        environment["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
        self.run(["chroot", sysroot, "depmod", "-a", kernel_version], env=environment)
        self.run([
            "chroot", sysroot, "dracut", "-N", "--persistent-policy", "by-uuid",
            "--force", f"/boot/{initrd}", kernel_version,
        ], env=environment)


class LinuxSession:
    def __init__(self, runner=None):
        self.runner = runner or Runner()
        self.mounts = []
        self.loops = []
        self.mappers = []

    def mount(self, source, target, options=None, recursive=False):
        arguments = ["mount"]
        if recursive:
            arguments.append("--rbind")
        elif options:
            arguments.extend(["-o", ",".join(options)])
        arguments.extend([source, target])
        self.runner.run(arguments)
        self.mounts.append((target, recursive))

    def loop(self, path):
        result = self.runner.run(["losetup", "--find", "--show", path], capture=True)
        device = result.stdout.strip()
        if not device.startswith("/dev/loop"):
            raise LuksError(f"Unexpected loop device: {device!r}")
        self.loops.append(device)
        return device

    def create_luks(self, device, mapper, passphrase, kdf_args=(), sector_size=None):
        self.mappers.append(mapper)
        return self.runner.create_luks(device, mapper, passphrase, kdf_args, sector_size)

    def cleanup(self):
        errors = []
        remaining_mounts = []
        for target, recursive in reversed(self.mounts):
            arguments = ["umount", "-R", target] if recursive else ["umount", target]
            try:
                self.runner.run(arguments)
            except Exception as error:
                errors.append(str(error))
                remaining_mounts.append((target, recursive))
        self.mounts = list(reversed(remaining_mounts))
        remaining_mappers = []
        for mapper in reversed(self.mappers):
            try:
                self.runner.close_luks(mapper)
            except Exception as error:
                errors.append(str(error))
                remaining_mappers.append(mapper)
        self.mappers = list(reversed(remaining_mappers))
        remaining_loops = []
        for device in reversed(self.loops):
            try:
                self.runner.run(["losetup", "-d", device])
            except Exception as error:
                errors.append(str(error))
                remaining_loops.append(device)
        self.loops = list(reversed(remaining_loops))
        if errors:
            raise LuksError("Cleanup failed: " + "; ".join(errors))

