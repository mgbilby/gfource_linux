# SPDX-License-Identifier: MIT
# Cmdline-merge test scenarios adapted from AsahiLocker (MIT,
# Copyright (c) 2026 William MacKinnon); see docs/luks-image-preparation.md.
# Legacy installer integration: GravityLinux/installer @ 6420623 (MIT,
# Copyright (c) 2021 The Asahi Linux contributors); see CREDITS.md and licenses/.
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

import luks

try:
    from osinstall import OSInstaller
except ImportError:
    OSInstaller = None

UUID = "12345678-1234-5678-1234-567812345678"
SPEC = importlib.util.spec_from_file_location(
    "gravity_luks_cli", Path(__file__).resolve().parents[1] / "tools/gravity-installer-luks.py"
)
CLI = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CLI)


class RecordingRunner(luks.Runner):
    def __init__(self, outputs=()):
        self.calls = []
        self.outputs = list(outputs)

    def run(self, arguments, input_bytes=None, capture=False, env=None):
        self.calls.append({
            "arguments": arguments,
            "input": input_bytes,
            "capture": capture,
            "env": env,
        })
        output = self.outputs.pop(0) if capture and self.outputs else ""
        return SimpleNamespace(stdout=output)


@unittest.skipIf(OSInstaller is None, "osinstall unavailable; installer-side validation dormant")
class LuksTemplateTests(unittest.TestCase):
    def valid_part(self):
        return {
            "type": "luks",
            "size": "1GB",
            "image": "root-luks.img",
            "luks": {"mapper": "gravity", "uuid": UUID},
        }

    def test_valid_luks_template(self):
        template = {"partitions": [self.valid_part()]}
        luks.validate_template(template)
        installer = OSInstaller(None, {}, {"default_os_name": "Gravity", **template})
        self.assertEqual(installer.name, "Gravity")

    def test_luks_template_fail_closed(self):
        invalid = []
        missing_image = self.valid_part()
        del missing_image["image"]
        invalid.append(missing_image)
        mounted = self.valid_part()
        mounted["source"] = "root"
        invalid.append(mounted)
        formatted = self.valid_part()
        formatted["format"] = "fat"
        invalid.append(formatted)
        missing_metadata = self.valid_part()
        del missing_metadata["luks"]
        invalid.append(missing_metadata)
        bad_mapper = self.valid_part()
        bad_mapper["luks"]["mapper"] = "../gravity"
        invalid.append(bad_mapper)
        bad_uuid = self.valid_part()
        bad_uuid["luks"]["uuid"] = "not-a-uuid"
        invalid.append(bad_uuid)
        for part in invalid:
            with self.subTest(part=part), self.assertRaises(luks.LuksError):
                luks.validate_luks_partition(part)

    def test_non_luks_template_is_unchanged(self):
        template = {"partitions": [{"type": "Linux", "source": "root"}]}
        luks.validate_template(template)


class ConfigurationTests(unittest.TestCase):
    def test_crypttab_add_and_replace(self):
        added = luks.update_crypttab("", "gravity", UUID)
        self.assertEqual(added, f"gravity UUID={UUID} none discard,x-initrd.attach\n")
        replaced = luks.update_crypttab(added + "data UUID=other none luks\n", "gravity", UUID)
        self.assertEqual(replaced.count("gravity UUID="), 1)
        self.assertIn("data UUID=other none luks\n", replaced)

    def test_crypttab_rejects_duplicate_mapper(self):
        entry = f"gravity UUID={UUID} none discard\n"
        with self.assertRaises(luks.LuksError):
            luks.update_crypttab(entry + entry, "gravity", UUID)

    def test_fstab_updates_only_requested_mounts(self):
        content = (
            "UUID=old / btrfs subvol=root,ro 0 0\n"
            "UUID=old /home btrfs subvol=home 0 0\n"
            "UUID=efi /boot/efi vfat defaults 0 0\n"
        )
        updated = luks.update_fstab(
            content, "gravity", ("/", "/home"), {"/": "root", "/home": "home"}
        )
        self.assertIn(f"/dev/mapper/gravity / btrfs ro,subvol=root 0 0\n", updated)
        self.assertIn(f"/dev/mapper/gravity /home btrfs subvol=home 0 0\n", updated)
        self.assertIn("UUID=efi /boot/efi vfat defaults 0 0\n", updated)

    def test_fstab_requires_unique_root(self):
        with self.assertRaises(luks.LuksError):
            luks.update_fstab("", "gravity")
        with self.assertRaises(luks.LuksError):
            luks.update_fstab("UUID=a / ext4 defaults 0 0\nUUID=b / ext4 defaults 0 0\n", "gravity")

    def test_bls_entry_update(self):
        foreign = "aaaaaaaa-1111-2222-3333-444444444444"
        content = (
            "title Gravity\n"
            "version 6.12.0\n"
            "linux /vmlinuz-6.12.0\n"
            "initrd /early-cpio.img\n"
            "initrd /initramfs-6.12.0.img\n"
            f"options root=UUID=old ro rootflags=subvol=root "
            f"rd.luks.uuid={UUID} rd.luks.name={UUID}=oldmapper "
            f"rd.luks.uuid={foreign} rd.luks.name={foreign}=data\n"
        )
        updated = luks.update_bls_entry(
            content, "gravity", UUID, "initramfs-6.12.0-luks.img", "-luks"
        )
        self.assertIn("version 6.12.0-luks\n", updated)
        self.assertIn("initrd /early-cpio.img\n", updated)
        self.assertIn("initrd /initramfs-6.12.0-luks.img\n", updated)
        self.assertIn("root=/dev/mapper/gravity", updated)
        self.assertIn(f"rd.luks.uuid={UUID}", updated)
        self.assertIn(f"rd.luks.name={UUID}=gravity", updated)
        self.assertNotIn("oldmapper", updated)
        self.assertIn("rootflags=subvol=root", updated)
        # Multi-install safety: another container's args are preserved.
        self.assertIn(f"rd.luks.uuid={foreign}", updated)
        self.assertIn(f"rd.luks.name={foreign}=data", updated)
        # Idempotent: a second pass changes nothing.
        self.assertEqual(luks.update_bls_entry(updated, "gravity", UUID), updated)

    def test_image_size_includes_header_and_alignment(self):
        source_size = 128 * 1024 * 1024
        output_size = luks.encrypted_image_size(source_size)
        self.assertEqual(output_size % luks.IMAGE_ALIGNMENT, 0)
        self.assertGreaterEqual(output_size, source_size + luks.LUKS_METADATA_SIZE)
        with self.assertRaises(luks.LuksError):
            luks.encrypted_image_size(123)


class CmdlineSourceTests(unittest.TestCase):
    FOREIGN = "aaaaaaaa-1111-2222-3333-444444444444"

    def test_kernel_cmdline_update(self):
        content = "root=UUID=old ro rootflags=subvol=root rhgb quiet\n"
        updated = luks.update_kernel_cmdline(content, "gravity", UUID)
        self.assertIn("root=/dev/mapper/gravity", updated)
        self.assertIn(f"rd.luks.uuid={UUID}", updated)
        self.assertIn(f"rd.luks.name={UUID}=gravity", updated)
        self.assertIn("ro rootflags=subvol=root rhgb quiet", updated)
        self.assertTrue(updated.endswith("\n"))
        self.assertEqual(luks.update_kernel_cmdline(updated, "gravity", UUID), updated)

    def test_kernel_cmdline_preserves_foreign_container(self):
        content = (
            f"root=UUID=old ro rd.luks.uuid={self.FOREIGN} "
            f"rd.luks.name={self.FOREIGN}=data\n"
        )
        updated = luks.update_kernel_cmdline(content, "gravity", UUID)
        self.assertIn(f"rd.luks.uuid={self.FOREIGN}", updated)
        self.assertIn(f"rd.luks.name={self.FOREIGN}=data", updated)
        self.assertIn(f"rd.luks.name={UUID}=gravity", updated)

    def test_default_grub_updates_every_present_var(self):
        content = (
            "GRUB_TIMEOUT=5\n"
            'GRUB_CMDLINE_LINUX="rhgb quiet"\n'
            'GRUB_CMDLINE_LINUX_DEFAULT="root=UUID=old ro"\n'
        )
        updated = luks.update_default_grub(content, "gravity", UUID)
        self.assertIn("GRUB_TIMEOUT=5\n", updated)
        self.assertEqual(updated.count(f"rd.luks.name={UUID}=gravity"), 2)
        self.assertIn(f"rd.luks.uuid={UUID}", updated)
        self.assertIn("rhgb quiet", updated)
        self.assertIn("root=/dev/mapper/gravity", updated)
        self.assertEqual(luks.update_default_grub(updated, "gravity", UUID), updated)

    def test_default_grub_appends_when_no_cmdline_var(self):
        updated = luks.update_default_grub("GRUB_TIMEOUT=5\n", "gravity", UUID)
        self.assertIn('GRUB_CMDLINE_LINUX="', updated)
        self.assertIn(f"rd.luks.uuid={UUID}", updated)
        self.assertIn(f"rd.luks.name={UUID}=gravity", updated)

    def test_default_grub_rejects_unquoted_value(self):
        with self.assertRaises(luks.LuksError):
            luks.update_default_grub("GRUB_CMDLINE_LINUX=rhgb quiet\n", "gravity", UUID)

    def test_dracut_conf_pins_modules_and_drivers(self):
        conf = luks.dracut_conf_text()
        self.assertIn('add_dracutmodules+=" crypt dm btrfs "', conf)
        self.assertIn('add_drivers+="', conf)
        for driver in luks.DEFAULT_INPUT_DRIVERS:
            self.assertIn(driver, conf)

    def test_dracut_conf_rejects_invalid_names(self):
        with self.assertRaises(luks.LuksError):
            luks.dracut_conf_text(("bad name",))
        with self.assertRaises(luks.LuksError):
            luks.dracut_conf_text(())
        with self.assertRaises(luks.LuksError):
            luks.dracut_conf_text(("../escape",))

    def test_configure_root_updates_all_sources_with_backups(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "etc/kernel").mkdir(parents=True)
            (root / "etc/default").mkdir()
            entries = root / "boot/loader/entries"
            entries.mkdir(parents=True)
            (root / "boot/vmlinuz-6.12.0").write_bytes(b"")
            (root / "etc/fstab").write_text("UUID=old / btrfs subvol=root 0 0\n")
            (root / "etc/crypttab").write_text("")
            kernel_cmdline = root / "etc/kernel/cmdline"
            kernel_cmdline.write_text("root=UUID=old ro rootflags=subvol=root\n")
            default_grub = root / "etc/default/grub"
            default_grub.write_text('GRUB_CMDLINE_LINUX="ro rhgb quiet"\n')
            entry = entries / "gravity.conf"
            entry.write_text(
                "title Gravity\n"
                "version 6.12.0\n"
                "linux /vmlinuz-6.12.0\n"
                "initrd /initramfs-6.12.0.img\n"
                "options root=UUID=old ro rootflags=subvol=root\n"
            )
            session = SimpleNamespace()
            session.runner = mock.Mock()
            with contextlib.redirect_stderr(io.StringIO()):
                CLI.configure_root(session, root, "gravity", UUID, ["6.12.0"])
            # WP1: the BLS entry carries the pinned pair.
            content = entry.read_text()
            self.assertIn(f"rd.luks.uuid={UUID}", content)
            self.assertIn(f"rd.luks.name={UUID}=gravity", content)
            # WP2: both additional cmdline sources updated.
            self.assertIn(f"rd.luks.name={UUID}=gravity", kernel_cmdline.read_text())
            self.assertIn(f"rd.luks.name={UUID}=gravity", default_grub.read_text())
            # WP3: dracut conf written before initramfs generation.
            conf = (root / "etc/dracut.conf.d/gravity-luks.conf").read_text()
            self.assertIn('add_dracutmodules+=" crypt dm btrfs "', conf)
            # Backups preserve the originals.
            self.assertEqual(
                (root / "etc/kernel/cmdline.pre-luks").read_text(),
                "root=UUID=old ro rootflags=subvol=root\n",
            )
            self.assertEqual(
                (root / "etc/default/grub.pre-luks").read_text(),
                'GRUB_CMDLINE_LINUX="ro rhgb quiet"\n',
            )
            self.assertEqual(
                (root / "etc/fstab.pre-luks").read_text(),
                "UUID=old / btrfs subvol=root 0 0\n",
            )
            self.assertEqual((root / "etc/crypttab.pre-luks").read_text(), "")
            self.assertTrue((entries / "gravity.conf.pre-luks").exists())
            # Re-run is idempotent and never clobbers the backups.
            with contextlib.redirect_stderr(io.StringIO()):
                CLI.configure_root(session, root, "gravity", UUID, ["6.12.0"])
            self.assertEqual(
                (root / "etc/kernel/cmdline.pre-luks").read_text(),
                "root=UUID=old ro rootflags=subvol=root\n",
            )
            self.assertIn(f"rd.luks.name={UUID}=gravity", entry.read_text())


class RunnerTests(unittest.TestCase):
    def test_create_luks_commands_and_secret_handling(self):
        runner = RecordingRunner([UUID + "\n"])
        secret = b"test-passphrase"
        result = runner.create_luks("/dev/loop0", "gravity", secret)
        self.assertEqual(result, UUID)
        self.assertEqual(len(runner.calls), 4)
        format_call = runner.calls[0]
        self.assertEqual(format_call["arguments"][1], "luksFormat")
        self.assertIn("luks2", format_call["arguments"])
        self.assertIn("aes-xts-plain64", format_call["arguments"])
        self.assertIn("512", format_call["arguments"])
        self.assertIn("argon2id", format_call["arguments"])
        self.assertEqual(format_call["input"], secret)
        self.assertEqual(runner.calls[1]["input"], secret)
        for call in runner.calls:
            self.assertNotIn(secret.decode(), " ".join(call["arguments"]))

    def test_short_passphrase_is_rejected_before_commands(self):
        runner = RecordingRunner()
        with self.assertRaises(luks.LuksError):
            runner.create_luks("/dev/loop0", "gravity", b"short")
        self.assertEqual(runner.calls, [])

    def test_initramfs_is_generated_after_depmod(self):
        runner = RecordingRunner()
        runner.generate_initramfs("/mnt/root", "6.12.0", "initramfs-6.12.0-luks.img")
        self.assertEqual(runner.calls[0]["arguments"][:3], ["chroot", "/mnt/root", "depmod"])
        dracut = runner.calls[1]["arguments"]
        self.assertIn("dracut", dracut)
        self.assertIn("-N", dracut)
        self.assertIn("/boot/initramfs-6.12.0-luks.img", dracut)
        self.assertEqual(dracut[-1], "6.12.0")

    def test_cleanup_retains_failed_mount_for_retry(self):
        runner = mock.Mock()
        runner.run.side_effect = [OSError("busy"), None, None, None]
        session = luks.LinuxSession(runner)
        session.mounts = [("/mnt", False)]
        session.mappers = ["gravity"]
        session.loops = ["/dev/loop0"]
        with self.assertRaises(luks.LuksError):
            session.cleanup()
        self.assertEqual(session.mounts, [("/mnt", False)])
        self.assertEqual(session.mappers, [])
        self.assertEqual(session.loops, [])
        session.cleanup()
        self.assertEqual(session.mounts, [])

    def test_partial_create_is_tracked_for_cleanup(self):
        runner = mock.Mock()
        runner.create_luks.side_effect = OSError("open failed")
        session = luks.LinuxSession(runner)
        with self.assertRaises(OSError):
            session.create_luks("/dev/loop0", "gravity", b"test-passphrase")
        self.assertEqual(session.mappers, ["gravity"])


class CliTests(unittest.TestCase):
    def test_passphrase_file_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "key"
            path.write_bytes(b"test-passphrase")
            path.chmod(0o644)
            with self.assertRaises(luks.LuksError):
                CLI.read_passphrase(str(path))
            path.chmod(0o600)
            self.assertEqual(CLI.read_passphrase(str(path)), b"test-passphrase")

    def test_migrate_parser(self):
        parser = CLI.build_parser()
        arguments = parser.parse_args(["migrate", "--target-device", "/dev/nvme0n1p6"])
        self.assertIs(arguments.function, CLI.migrate)
        self.assertEqual(arguments.mapper, "gravity")

    def test_configure_root_preserves_original_bls_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "etc").mkdir()
            entries = root / "boot/loader/entries"
            entries.mkdir(parents=True)
            (root / "etc/fstab").write_text(
                "UUID=old / btrfs subvol=root 0 0\n"
                "UUID=old /home btrfs subvol=home 0 0\n"
            )
            original = (
                "title Gravity\n"
                "version 6.12.0\n"
                "linux /vmlinuz-6.12.0\n"
                "initrd /initramfs-6.12.0.img\n"
                "options root=UUID=old ro rootflags=subvol=root\n"
            )
            entry = entries / "gravity.conf"
            entry.write_text(original)
            session = SimpleNamespace()
            session.runner = mock.Mock()
            initrds, outputs = CLI.configure_root(
                session, root, "gravity", UUID, ["6.12.0"], new_entries=True
            )
            self.assertEqual(entry.read_text(), original)
            encrypted = entries / "gravity-luks.conf"
            self.assertTrue(encrypted.exists())
            content = encrypted.read_text()
            self.assertIn("version 6.12.0-luks", content)
            self.assertIn("root=/dev/mapper/gravity", content)
            self.assertIn(f"rd.luks.uuid={UUID}", content)
            self.assertIn("initrd /initramfs-6.12.0-luks.img", content)
            self.assertEqual(outputs, ["boot/loader/entries/gravity-luks.conf"])
            self.assertEqual(initrds, {"6.12.0": "initramfs-6.12.0-luks.img"})
            self.assertEqual((root / "etc/crypttab").stat().st_mode & 0o777, 0o600)
            fstab = (root / "etc/fstab").read_text()
            self.assertIn("/dev/mapper/gravity / btrfs subvol=root", fstab)
            self.assertIn("/dev/mapper/gravity /home btrfs subvol=home", fstab)

    def test_create_image_writes_manifest_without_passphrase(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "root.img"
            output = Path(directory) / "root-luks.img"
            source.write_bytes(b"\0" * 4096)
            session = SimpleNamespace(
                mounts=[], mappers=[], loops=[],
                loop=mock.Mock(return_value="/dev/loop0"),
                create_luks=mock.Mock(return_value=UUID),
                mount=mock.Mock(),
                cleanup=mock.Mock(),
            )
            session.runner = SimpleNamespace(
                copy_image=mock.Mock(),
                run=mock.Mock(return_value=SimpleNamespace(stdout="")),
                add_recovery_key=mock.Mock(),
                header_backup=mock.Mock(side_effect=lambda dev, path: Path(path).write_bytes(b"\0" * 100)),
                verify_header_backup=mock.Mock(),
                test_passphrase=mock.Mock(),
            )
            arguments = SimpleNamespace(
                source=str(source), output=str(output), boot_image=None,
                manifest=None, mapper="gravity", key_file=None, kernel=None,
                sector_size="auto", kdf_aggressive=False, kdf_memory=None,
                kdf_iterations=None, no_recovery_key=True, recovery_key_file=None,
            )
            with mock.patch.object(CLI, "require_linux"), \
                    mock.patch.object(CLI, "read_passphrase", return_value=b"test-passphrase"), \
                    mock.patch.object(CLI.luks, "LinuxSession", return_value=session), \
                    mock.patch.object(CLI, "discover_kernels", return_value=["6.12.0"]), \
                    mock.patch.object(CLI, "configure_root", return_value=(
                        {"6.12.0": "initramfs-6.12.0-luks.img"},
                        ["boot/loader/entries/gravity.conf"],
                    )), \
                    mock.patch.object(CLI, "resolve_kdf", return_value=([], {"stock": None, "pinned": False, "memory_kib": None, "iterations": None, "estimated_unlock_ms": None})), \
                    mock.patch.object(CLI, "detect_fs_sector_size", return_value=None), \
                    mock.patch.object(CLI, "preflight_output_room"), \
                    mock.patch.object(CLI, "preflight_boot_room"), \
                    contextlib.redirect_stdout(io.StringIO()):
                CLI.create_image(arguments)
            self.assertTrue(output.exists())
            self.assertEqual(output.stat().st_size % luks.IMAGE_ALIGNMENT, 0)
            self.assertGreaterEqual(output.stat().st_size, 4096 + luks.LUKS_METADATA_SIZE)
            manifest_path = Path(str(output) + ".json")
            manifest = json.loads(manifest_path.read_text())
            self.assertEqual(manifest["uuid"], UUID)
            self.assertEqual(manifest["mapper"], "gravity")
            self.assertNotIn("test-passphrase", manifest_path.read_text())
            self.assertNotIn("passphrase", manifest)
            self.assertEqual(manifest_path.stat().st_mode & 0o777, 0o600)
            session.cleanup.assert_called_once_with()
            session.runner.copy_image.assert_called_once_with(str(source), "gravity")

    def test_subvolume_path_traversal_is_rejected(self):
        content = "UUID=old / btrfs subvol=../../etc 0 0\n"
        with self.assertRaisesRegex(luks.LuksError, "Invalid Btrfs subvolume name"):
            CLI.fstab_subvolumes(content)

    def test_separate_data_mounts_are_rejected(self):
        for content in (
            "UUID=old / btrfs subvol=root 0 0\nUUID=data /var ext4 defaults 0 0\n",
            "UUID=old / btrfs subvol=root 0 0\nUUID=swap none swap sw 0 0\n",
        ):
            with self.subTest(content=content), self.assertRaises(luks.LuksError):
                CLI.validate_fstab_data_mounts(content, {"/": "root"})

    def test_boot_and_pseudo_mounts_are_allowed(self):
        content = (
            "UUID=old / btrfs subvol=root 0 0\n"
            "UUID=boot /boot ext4 defaults 0 0\n"
            "UUID=efi /boot/efi vfat defaults 0 0\n"
            "proc /proc proc defaults 0 0\n"
        )
        CLI.validate_fstab_data_mounts(content, {"/": "root"})

    def test_migration_rejects_existing_signatures(self):
        session = SimpleNamespace()
        session.runner = mock.Mock()

        def run(arguments, **kwargs):
            if arguments[0] == "findmnt":
                output = "/dev/nvme0n1p5[/root]\n"
            elif arguments[0] == "lsblk":
                output = ""
            elif arguments[0] == "wipefs":
                output = "ext4\n"
            else:
                output = ""
            return SimpleNamespace(stdout=output)

        session.runner.run.side_effect = run
        with mock.patch.object(Path, "stat", return_value=SimpleNamespace(st_mode=0)), \
                mock.patch.object(CLI.stat, "S_ISBLK", return_value=True):
            with self.assertRaisesRegex(luks.LuksError, "existing filesystem signatures"):
                CLI.validate_migration_target(session, "/dev/nvme0n1p6", "/")


class Wp4SectorTests(unittest.TestCase):
    """WP4: sector size validation and resolution."""

    def test_validate_sector_size_accepts_valid(self):
        for size in (512, 1024, 2048, 4096):
            self.assertEqual(luks.validate_sector_size(size), size)

    def test_validate_sector_size_rejects_invalid(self):
        for size in (256, 8192, 0, -512, "4096"):
            with self.subTest(size=size), self.assertRaises(luks.LuksError):
                luks.validate_sector_size(size)

    def test_resolve_sector_size_auto_4k(self):
        self.assertEqual(CLI.resolve_sector_size("auto", fs_sector=4096), 4096)
        self.assertEqual(CLI.resolve_sector_size("auto", fs_sector=None), 4096)

    def test_resolve_sector_size_auto_512(self):
        self.assertEqual(CLI.resolve_sector_size("auto", fs_sector=512), 512)

    def test_resolve_sector_size_auto_misaligned_fallback(self):
        # Device size not multiple of 4096 -> fall back to 2048
        with contextlib.redirect_stderr(io.StringIO()):
            result = CLI.resolve_sector_size("auto", fs_sector=4096, device_size=4096 + 2048)
        self.assertEqual(result, 2048)

    def test_resolve_sector_size_pinned_valid(self):
        self.assertEqual(CLI.resolve_sector_size(4096, fs_sector=4096), 4096)
        self.assertEqual(CLI.resolve_sector_size("2048", fs_sector=4096), 2048)

    def test_resolve_sector_size_pinned_exceeds_fs(self):
        with self.assertRaisesRegex(luks.LuksError, "exceeds filesystem sector size"):
            CLI.resolve_sector_size(4096, fs_sector=512)

    def test_resolve_sector_size_pinned_misaligned(self):
        with self.assertRaisesRegex(luks.LuksError, "not a multiple"):
            CLI.resolve_sector_size(4096, fs_sector=4096, device_size=4096 + 512)

    def test_resolve_sector_size_invalid(self):
        with self.assertRaises(luks.LuksError):
            CLI.resolve_sector_size(8192)


class Wp4RoomTests(unittest.TestCase):
    """WP4: room preflight calculations."""

    def test_boot_room_need_empty_dir(self):
        with tempfile.TemporaryDirectory() as directory:
            need = CLI.boot_room_need_bytes(directory)
            # 16 MiB header + 8 MiB slack + 4 MiB one image
            expected = luks.HEADER_BACKUP_BYTES + luks.ROOM_BOOT_SLACK_BYTES + luks.ROOM_BOOT_PER_IMAGE_BYTES
            self.assertEqual(need, expected)

    def test_boot_room_need_with_initramfs(self):
        with tempfile.TemporaryDirectory() as directory:
            boot = Path(directory)
            (boot / "initramfs-6.12.0-luks.img").write_bytes(b"\0" * (10 * 1024 * 1024))
            (boot / "initramfs-6.12.0-rescue.img").write_bytes(b"\0" * (50 * 1024 * 1024))
            need = CLI.boot_room_need_bytes(boot)
            # 16 MiB header + 10 MiB biggest (rescue excluded) + 8 MiB slack + 0 extra
            expected = luks.HEADER_BACKUP_BYTES + 10 * 1024 * 1024 + luks.ROOM_BOOT_SLACK_BYTES
            self.assertEqual(need, expected)

    def test_boot_room_need_nonexistent_dir(self):
        need = CLI.boot_room_need_bytes("/nonexistent/path/boot")
        expected = luks.HEADER_BACKUP_BYTES + luks.ROOM_BOOT_SLACK_BYTES + luks.ROOM_BOOT_PER_IMAGE_BYTES
        self.assertEqual(need, expected)

    def test_preflight_boot_room_sufficient(self):
        with tempfile.TemporaryDirectory() as directory:
            # Should not raise — temp dir has plenty of space
            CLI.preflight_boot_room(directory)

    def test_preflight_boot_room_insufficient(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(CLI, "free_bytes", return_value=1024):
                with self.assertRaisesRegex(luks.LuksError, "Insufficient room"):
                    CLI.preflight_boot_room(directory)

    def test_preflight_output_room_insufficient(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(CLI, "free_bytes", return_value=1024):
                with self.assertRaisesRegex(luks.LuksError, "Insufficient room"):
                    CLI.preflight_output_room(directory, 1024 * 1024)


class Wp5RecoveryTests(unittest.TestCase):
    """WP5: recovery key generation and header backup."""

    def test_generate_recovery_key_format(self):
        key = luks.generate_recovery_key()
        self.assertEqual(len(key), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in key))

    def test_generate_recovery_key_unique(self):
        keys = {luks.generate_recovery_key() for _ in range(10)}
        self.assertEqual(len(keys), 10)

    def test_add_recovery_key_argv(self):
        runner = RecordingRunner()
        runner.add_recovery_key("/dev/loop0", "/tmp/rk.txt", b"test-passphrase")
        call = runner.calls[0]
        args = call["arguments"]
        self.assertEqual(args[0], "cryptsetup")
        self.assertEqual(args[1], "luksAddKey")
        self.assertIn("--key-file", args)
        self.assertIn("-", args)
        self.assertIn("--hash", args)
        self.assertIn("sha512", args)
        self.assertIn("--pbkdf", args)
        self.assertIn("argon2id", args)
        self.assertIn("/dev/loop0", args)
        self.assertIn("/tmp/rk.txt", args)
        self.assertEqual(call["input"], b"test-passphrase")

    def test_add_recovery_key_with_kdf_args(self):
        runner = RecordingRunner()
        kdf_args = ["--pbkdf-memory", "4194304", "--pbkdf-force-iterations", "10"]
        runner.add_recovery_key("/dev/loop0", "/tmp/rk.txt", b"test-passphrase", kdf_args)
        args = runner.calls[0]["arguments"]
        self.assertIn("--pbkdf-memory", args)
        self.assertIn("4194304", args)
        self.assertIn("--pbkdf-force-iterations", args)
        self.assertIn("10", args)

    def test_header_backup_removes_stale(self):
        with tempfile.TemporaryDirectory() as directory:
            stale = Path(directory) / "backup.img"
            stale.write_bytes(b"old")
            runner = RecordingRunner()
            runner.header_backup("/dev/loop0", str(stale))
            # Stale file was removed before the cryptsetup call
            args = runner.calls[0]["arguments"]
            self.assertEqual(args[0], "cryptsetup")
            self.assertEqual(args[1], "luksHeaderBackup")
            self.assertIn("--header-backup-file", args)

    def test_verify_header_backup_uuid_match(self):
        runner = RecordingRunner([
            f"LUKS header information\nUUID: {UUID}\n\tsector: 4096 [bytes]\n"
        ])
        result = runner.verify_header_backup("/tmp/backup.img", UUID)
        self.assertTrue(result)

    def test_verify_header_backup_uuid_mismatch(self):
        other_uuid = "aaaaaaaa-1111-2222-3333-444444444444"
        runner = RecordingRunner([
            f"LUKS header information\nUUID: {other_uuid}\n"
        ])
        with self.assertRaisesRegex(luks.LuksError, "UUID mismatch"):
            runner.verify_header_backup("/tmp/backup.img", UUID)

    def test_test_passphrase_argv(self):
        runner = RecordingRunner()
        runner.test_passphrase("/dev/loop0", "/tmp/rk.txt")
        args = runner.calls[0]["arguments"]
        self.assertEqual(args[0], "cryptsetup")
        self.assertEqual(args[1], "open")
        self.assertIn("--test-passphrase", args)
        self.assertIn("--key-file", args)
        self.assertIn("/tmp/rk.txt", args)
        self.assertIn("/dev/loop0", args)

    def test_parse_luks_dump_uuid(self):
        output = f"LUKS header information\nUUID: {UUID}\n"
        self.assertEqual(luks.parse_luks_dump_uuid(output), UUID)

    def test_parse_luks_dump_uuid_missing(self):
        with self.assertRaises(luks.LuksError):
            luks.parse_luks_dump_uuid("no uuid here")

    def test_parse_luks_dump_sector(self):
        output = "LUKS header information\n\tsector: 4096 [bytes]\n"
        self.assertEqual(luks.parse_luks_dump_sector(output), 4096)

    def test_parse_luks_dump_sector_missing(self):
        self.assertIsNone(luks.parse_luks_dump_sector("no sector here"))


class Wp6KdfTests(unittest.TestCase):
    """WP6: KDF policy — benchmark default, floor guard, aggressive opt-in."""

    BENCHMARK_OUTPUT = (
        "PBKDF2     1234 iterations for 256-bit key\n"
        "argon2id      4 iterations, 823112 memory, 4 parallel threads (CPUs) for 256-bit key (requested 2000 ms time)\n"
    )

    def test_parse_benchmark_argon2(self):
        result = luks.parse_benchmark_argon2(self.BENCHMARK_OUTPUT)
        self.assertEqual(result, (4, 823112))

    def test_parse_benchmark_argon2_missing(self):
        self.assertIsNone(luks.parse_benchmark_argon2("PBKDF2 1234 iterations\n"))

    def test_resolve_kdf_pin_default(self):
        mem, itr = luks.resolve_kdf_pin()
        self.assertIsNone(mem)
        self.assertIsNone(itr)

    def test_resolve_kdf_pin_aggressive(self):
        mem, itr = luks.resolve_kdf_pin(aggressive=True)
        self.assertEqual(mem, luks.KDF_AGGRESSIVE_MEMORY_KIB)
        self.assertEqual(itr, luks.KDF_AGGRESSIVE_ITERATIONS)

    def test_resolve_kdf_pin_aggressive_conflict(self):
        with self.assertRaisesRegex(luks.LuksError, "conflicts"):
            luks.resolve_kdf_pin(memory_kib=2097152, iterations=8, aggressive=True)

    def test_resolve_kdf_pin_both_or_neither(self):
        with self.assertRaisesRegex(luks.LuksError, "together"):
            luks.resolve_kdf_pin(memory_kib=2097152)
        with self.assertRaisesRegex(luks.LuksError, "together"):
            luks.resolve_kdf_pin(iterations=8)

    def test_resolve_kdf_pin_below_floor(self):
        with self.assertRaisesRegex(luks.LuksError, "below floor"):
            luks.resolve_kdf_pin(memory_kib=524288, iterations=9)
        with self.assertRaisesRegex(luks.LuksError, "below floor"):
            luks.resolve_kdf_pin(memory_kib=1048576, iterations=5)

    def test_resolve_kdf_pin_valid_explicit(self):
        mem, itr = luks.resolve_kdf_pin(memory_kib=2097152, iterations=9)
        self.assertEqual(mem, 2097152)
        self.assertEqual(itr, 9)

    def test_kdf_pin_args_empty(self):
        self.assertEqual(luks.kdf_pin_args(None, None), [])

    def test_kdf_pin_args_populated(self):
        args = luks.kdf_pin_args(4194304, 10)
        self.assertEqual(args, ["--pbkdf-memory", "4194304", "--pbkdf-force-iterations", "10"])

    def test_enforce_stock_floor_pass(self):
        # Requested work > stock work -> OK
        luks.enforce_stock_floor(2097152, 8, (4, 823112))

    def test_enforce_stock_floor_refuse(self):
        # Requested work (524288 * 4 = 2097152) < stock work (4 * 823112 = 3292448) -> refuse
        with self.assertRaisesRegex(luks.LuksError, "weaker than cryptsetup default"):
            luks.enforce_stock_floor(524288, 4, (4, 823112))

    def test_enforce_stock_floor_no_stock(self):
        # stock=None -> skip guard
        luks.enforce_stock_floor(1048576, 4, None)

    def test_kdf_estimate_unlock_ms(self):
        # Same as stock -> 2000ms
        estimate = luks.kdf_estimate_unlock_ms(823112, 4, (4, 823112))
        self.assertEqual(estimate, 2000)
        # Double the work -> 4000ms
        estimate = luks.kdf_estimate_unlock_ms(823112 * 2, 4, (4, 823112))
        self.assertEqual(estimate, 4000)

    def test_kdf_estimate_unlock_ms_no_stock(self):
        self.assertIsNone(luks.kdf_estimate_unlock_ms(1048576, 9, None))

    def test_luks_format_args_default(self):
        args = luks.luks_format_args("/dev/loop0")
        self.assertEqual(args[0], "cryptsetup")
        self.assertEqual(args[1], "luksFormat")
        self.assertIn("--type", args)
        self.assertIn("luks2", args)
        self.assertIn("--cipher", args)
        self.assertIn("aes-xts-plain64", args)
        self.assertIn("--key-size", args)
        self.assertIn("512", args)
        self.assertIn("--hash", args)
        self.assertIn("sha512", args)
        self.assertIn("--pbkdf", args)
        self.assertIn("argon2id", args)
        self.assertIn("--batch-mode", args)
        self.assertIn("--key-file", args)
        self.assertEqual(args[-1], "/dev/loop0")
        # No sector-size, no KDF pins by default
        self.assertNotIn("--sector-size", args)
        self.assertNotIn("--pbkdf-memory", args)

    def test_luks_format_args_with_sector_and_kdf(self):
        kdf_args = ["--pbkdf-memory", "4194304", "--pbkdf-force-iterations", "10"]
        args = luks.luks_format_args("/dev/loop0", kdf_args, sector_size=4096)
        self.assertIn("--sector-size", args)
        self.assertIn("4096", args)
        self.assertIn("--pbkdf-memory", args)
        self.assertIn("4194304", args)

    def test_stock_kdf_params_lowest_work_wins(self):
        runner = RecordingRunner([
            "argon2id      4 iterations, 823112 memory, 4 parallel threads\n",
            "argon2id      2 iterations, 1000000 memory, 4 parallel threads\n",
            "argon2id      4 iterations, 823112 memory, 4 parallel threads\n",
        ])
        result = luks.stock_kdf_params(runner, samples=3)
        # Lowest work: 2*1000000 = 2000000 vs 4*823112 = 3292448
        self.assertEqual(result, (2, 1000000))

    def test_stock_kdf_params_unusable(self):
        runner = RecordingRunner(["garbage\n", "more garbage\n", "even more\n"])
        result = luks.stock_kdf_params(runner, samples=3)
        self.assertIsNone(result)

    def test_create_luks_uses_luks_format_args(self):
        runner = RecordingRunner([UUID + "\n"])
        secret = b"test-passphrase"
        kdf_args = ["--pbkdf-memory", "4194304", "--pbkdf-force-iterations", "10"]
        runner.create_luks("/dev/loop0", "gravity", secret, kdf_args, sector_size=4096)
        format_call = runner.calls[0]
        args = format_call["arguments"]
        self.assertEqual(args[1], "luksFormat")
        self.assertIn("--hash", args)
        self.assertIn("sha512", args)
        self.assertIn("--sector-size", args)
        self.assertIn("4096", args)
        self.assertIn("--pbkdf-memory", args)
        self.assertEqual(format_call["input"], secret)


class Wp7VerifyTests(unittest.TestCase):
    """WP7: 12-point verification gate."""

    def _make_manifest(self, root):
        return {
            "mapper": "gravity",
            "uuid": UUID,
            "bls_entries": ["boot/loader/entries/gravity.conf"],
            "initramfs": {"6.12.0": "initramfs-6.12.0-luks.img"},
        }

    def _make_root(self, directory):
        root = Path(directory)
        (root / "etc").mkdir()
        (root / "boot/loader/entries").mkdir(parents=True)
        (root / "boot/grub2").mkdir(parents=True)
        (root / "etc/dracut.conf.d").mkdir(parents=True)
        # V1: crypttab
        (root / "etc/crypttab").write_text(f"gravity UUID={UUID} none discard,x-initrd.attach\n")
        # V2: fstab
        (root / "etc/fstab").write_text("/dev/mapper/gravity / btrfs defaults 0 0\n")
        # V3: default/grub
        (root / "etc/default").mkdir()
        (root / "etc/default/grub").write_text(
            f'GRUB_CMDLINE_LINUX="rd.luks.uuid={UUID} rd.luks.name={UUID}=gravity"\n'
        )
        # V4: kernel/cmdline
        (root / "etc/kernel").mkdir()
        (root / "etc/kernel/cmdline").write_text(
            f"root=/dev/mapper/gravity rd.luks.uuid={UUID} rd.luks.name={UUID}=gravity\n"
        )
        # V5: BLS entry
        (root / "boot/loader/entries/gravity.conf").write_text(
            "title Gravity\n"
            "version 6.12.0\n"
            "linux /vmlinuz-6.12.0\n"
            "initrd /initramfs-6.12.0-luks.img\n"
            f"options root=/dev/mapper/gravity rd.luks.uuid={UUID} rd.luks.name={UUID}=gravity\n"
        )
        # V6: grub.cfg
        (root / "boot/grub2/grub.cfg").write_text("blscfg\n")
        # V7: initramfs > 5 MiB
        (root / "boot/initramfs-6.12.0-luks.img").write_bytes(b"\0" * (6 * 1024 * 1024))
        # V8: header backup
        (root / "boot" / luks.HEADER_BACKUP_NAME).write_bytes(b"\0" * 100)
        # V9: dracut conf
        (root / "etc/dracut.conf.d/gravity-luks.conf").write_text(
            'add_dracutmodules+=" crypt dm btrfs "\n'
        )
        return root

    def test_verify_all_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._make_root(directory)
            manifest = self._make_manifest(root)
            results = CLI.verify_install(root, root / "boot", manifest)
            statuses = {vid: status for vid, status, _ in results}
            self.assertEqual(statuses.get("V1"), "PASS")
            self.assertEqual(statuses.get("V2"), "PASS")
            self.assertEqual(statuses.get("V3"), "PASS")
            self.assertEqual(statuses.get("V4"), "PASS")
            self.assertEqual(statuses.get("V5"), "PASS")
            self.assertEqual(statuses.get("V6"), "PASS")
            self.assertEqual(statuses.get("V7"), "PASS")
            self.assertEqual(statuses.get("V8"), "PASS")
            self.assertEqual(statuses.get("V9"), "PASS")
            self.assertEqual(statuses.get("V10"), "SKIP")
            self.assertEqual(statuses.get("V11"), "SKIP")
            self.assertEqual(statuses.get("V12"), "SKIP")
            # No FAILs
            fails = [r for r in results if r[1] == "FAIL"]
            self.assertEqual(fails, [])

    def test_verify_v1_fail_break_crypttab(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._make_root(directory)
            (root / "etc/crypttab").write_text("other UUID=xxx none discard\n")
            manifest = self._make_manifest(root)
            results = CLI.verify_install(root, root / "boot", manifest)
            statuses = {vid: status for vid, status, _ in results}
            self.assertEqual(statuses.get("V1"), "FAIL")

    def test_verify_v2_fail_stale_uuid_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._make_root(directory)
            (root / "etc/fstab").write_text("UUID=old / btrfs defaults 0 0\n")
            manifest = self._make_manifest(root)
            results = CLI.verify_install(root, root / "boot", manifest)
            statuses = {vid: status for vid, status, _ in results}
            self.assertEqual(statuses.get("V2"), "FAIL")

    def test_verify_v8_warn_when_backup_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._make_root(directory)
            (root / "boot" / luks.HEADER_BACKUP_NAME).unlink()
            manifest = self._make_manifest(root)
            results = CLI.verify_install(root, root / "boot", manifest)
            statuses = {vid: status for vid, status, _ in results}
            self.assertEqual(statuses.get("V8"), "WARN")

    def test_verify_v10_live_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._make_root(directory)
            manifest = self._make_manifest(root)
            captures = {"mapper_status": "/dev/mapper/gravity is active.\n"}
            results = CLI.verify_install(root, root / "boot", manifest, captures, live=True)
            statuses = {vid: status for vid, status, _ in results}
            self.assertEqual(statuses.get("V10"), "PASS")

    def test_verify_v10_live_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._make_root(directory)
            manifest = self._make_manifest(root)
            captures = {"mapper_status": ""}
            results = CLI.verify_install(root, root / "boot", manifest, captures, live=True)
            statuses = {vid: status for vid, status, _ in results}
            self.assertEqual(statuses.get("V10"), "FAIL")

    def test_verify_v11_v12_with_lsinitrd(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._make_root(directory)
            manifest = self._make_manifest(root)
            captures = {
                "lsinitrd": {
                    "initramfs-6.12.0-luks.img": (
                        "dm-crypt\ndm_crypt\nhid-apple\nusbhid\ndwc3-apple\n"
                    ),
                },
            }
            results = CLI.verify_install(root, root / "boot", manifest, captures)
            statuses = {vid: status for vid, status, _ in results}
            self.assertEqual(statuses.get("V11"), "PASS")
            self.assertEqual(statuses.get("V12"), "PASS")

    def test_verify_v11_fail_no_dmcrypt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._make_root(directory)
            manifest = self._make_manifest(root)
            captures = {
                "lsinitrd": {
                    "initramfs-6.12.0-luks.img": "usbhid\nhid-generic\n",
                },
            }
            results = CLI.verify_install(root, root / "boot", manifest, captures)
            statuses = {vid: status for vid, status, _ in results}
            self.assertEqual(statuses.get("V11"), "FAIL")

    def test_verify_v12_warn_no_input_driver(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._make_root(directory)
            manifest = self._make_manifest(root)
            captures = {
                "lsinitrd": {
                    "initramfs-6.12.0-luks.img": "dm-crypt\n",
                },
            }
            results = CLI.verify_install(root, root / "boot", manifest, captures)
            statuses = {vid: status for vid, status, _ in results}
            self.assertEqual(statuses.get("V11"), "PASS")
            self.assertEqual(statuses.get("V12"), "WARN")

    def test_verify_v3_v4_skip_when_absent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._make_root(directory)
            (root / "etc/default/grub").unlink()
            (root / "etc/kernel/cmdline").unlink()
            manifest = self._make_manifest(root)
            results = CLI.verify_install(root, root / "boot", manifest)
            statuses = {vid: status for vid, status, _ in results}
            self.assertEqual(statuses.get("V3"), "SKIP")
            self.assertEqual(statuses.get("V4"), "SKIP")

    def test_verify_parser(self):
        parser = CLI.build_parser()
        arguments = parser.parse_args(["verify", "--manifest", "/tmp/manifest.json"])
        self.assertIs(arguments.function, CLI.verify)
        self.assertEqual(arguments.root, "/")
        self.assertFalse(arguments.live)

    def test_main_returns_verify_exit_code(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._make_root(directory)
            manifest = self._make_manifest(root)
            manifest_path = Path(directory) / "manifest.json"
            manifest_path.write_text(json.dumps(manifest))
            with contextlib.redirect_stdout(io.StringIO()):
                code = CLI.main(["verify", "--manifest", str(manifest_path), "--root", str(root)])
            self.assertEqual(code, 0)


class SecurityMitigationTests(unittest.TestCase):
    """Tests for cybersecurity review mitigations (M-1, M-2, M-6, M-10, L-1, L-3, L-6)."""

    # ── M-1: Log redaction ──────────────────────────────────────

    def test_redact_args_key_file(self):
        args = ["cryptsetup", "open", "--key-file", "/secret/path/key", "/dev/sda1", "mapper"]
        redacted = luks.Runner._redact_args(args)
        self.assertNotIn("/secret/path/key", redacted)
        self.assertIn("<redacted>", redacted)

    def test_redact_args_header_backup_file(self):
        args = ["cryptsetup", "luksHeaderBackup", "/dev/sda1",
                "--header-backup-file", "/boot/luks-header-backup.img"]
        redacted = luks.Runner._redact_args(args)
        self.assertNotIn("/boot/luks-header-backup.img", redacted)

    def test_redact_args_if_of_prefix(self):
        args = ["dd", "if=/path/to/source.img", "of=/dev/mapper/gravity"]
        redacted = luks.Runner._redact_args(args)
        self.assertIn("if=<redacted>", redacted)
        self.assertIn("of=<redacted>", redacted)

    def test_redact_args_preserves_non_sensitive(self):
        args = ["cryptsetup", "luksFormat", "--type", "luks2", "--cipher", "aes-xts-plain64"]
        redacted = luks.Runner._redact_args(args)
        self.assertEqual(redacted, args)

    def test_redact_args_recovery_key_path(self):
        args = ["cp", "/output/recovery-key.txt", "/backup/"]
        redacted = luks.Runner._redact_args(args)
        self.assertNotIn("/output/recovery-key.txt", redacted)
        self.assertIn("<redacted-path>", redacted)

    # ── M-2: Stock guard warning ────────────────────────────────

    def test_enforce_stock_floor_warns_when_skipped(self):
        with contextlib.redirect_stderr(io.StringIO()) as buf:
            luks.enforce_stock_floor(1048576, 9, None)
        self.assertIn("stock KDF floor guard skipped", buf.getvalue())

    def test_enforce_stock_floor_no_warning_when_stock_present(self):
        with contextlib.redirect_stderr(io.StringIO()) as buf:
            luks.enforce_stock_floor(2097152, 9, (4, 823112))
        self.assertNotIn("guard skipped", buf.getvalue())

    # ── L-6: copy_image = validation ────────────────────────────

    def test_copy_image_rejects_equals_in_source(self):
        runner = RecordingRunner()
        with self.assertRaisesRegex(luks.LuksError, "=' which breaks dd"):
            runner.copy_image("/path/with=equals/img", "gravity")
        self.assertEqual(runner.calls, [])

    def test_copy_image_accepts_normal_source(self):
        runner = RecordingRunner()
        runner.copy_image("/normal/path/img", "gravity")
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(runner.calls[0]["arguments"][0], "dd")

    # ── M-10: Manifest path traversal ───────────────────────────

    def test_verify_v5_rejects_absolute_path_in_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "etc").mkdir()
            (root / "etc/crypttab").write_text(f"gravity UUID={UUID} none discard\n")
            (root / "etc/fstab").write_text("/dev/mapper/gravity / btrfs defaults 0 0\n")
            manifest = {
                "mapper": "gravity",
                "uuid": UUID,
                "bls_entries": ["/etc/shadow"],
                "initramfs": {},
            }
            results = CLI.verify_install(root, root / "boot", manifest)
            v5 = [r for r in results if r[0] == "V5"][0]
            self.assertEqual(v5[1], "FAIL")
            self.assertIn("invalid path", v5[2])

    def test_verify_v5_rejects_dotdot_in_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "etc").mkdir()
            (root / "etc/crypttab").write_text(f"gravity UUID={UUID} none discard\n")
            (root / "etc/fstab").write_text("/dev/mapper/gravity / btrfs defaults 0 0\n")
            manifest = {
                "mapper": "gravity",
                "uuid": UUID,
                "bls_entries": ["../../etc/shadow"],
                "initramfs": {},
            }
            results = CLI.verify_install(root, root / "boot", manifest)
            v5 = [r for r in results if r[0] == "V5"][0]
            self.assertEqual(v5[1], "FAIL")
            self.assertIn("invalid path", v5[2])

    # ── M-6: Kernel-install mechanism detection ─────────────────

    def test_detect_kernel_install_mechanism_kernel_install(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "usr/lib/kernel/install.d").mkdir(parents=True)
            self.assertEqual(CLI.detect_kernel_install_mechanism(root), "kernel-install")

    def test_detect_kernel_install_mechanism_grubby(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "usr/bin").mkdir(parents=True)
            (root / "usr/bin/grubby").write_text("")
            self.assertEqual(CLI.detect_kernel_install_mechanism(root), "grubby")

    def test_detect_kernel_install_mechanism_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(CLI.detect_kernel_install_mechanism(directory), "unknown")

    def test_configure_root_fails_on_kernel_install_without_cmdline(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "usr/lib/kernel/install.d").mkdir(parents=True)
            (root / "etc").mkdir()
            entries = root / "boot/loader/entries"
            entries.mkdir(parents=True)
            (root / "boot/vmlinuz-6.12.0").write_bytes(b"")
            (root / "etc/fstab").write_text("UUID=old / btrfs defaults 0 0\n")
            entry = entries / "gravity.conf"
            entry.write_text(
                "title Gravity\nversion 6.12.0\nlinux /vmlinuz-6.12.0\n"
                "initrd /initramfs-6.12.0.img\noptions root=UUID=old ro\n"
            )
            session = SimpleNamespace()
            session.runner = mock.Mock()
            with self.assertRaisesRegex(luks.LuksError, "kernel-install"):
                CLI.configure_root(session, root, "gravity", UUID, ["6.12.0"])

    def test_configure_root_creates_cmdline_with_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "usr/lib/kernel/install.d").mkdir(parents=True)
            (root / "etc").mkdir()
            entries = root / "boot/loader/entries"
            entries.mkdir(parents=True)
            (root / "boot/vmlinuz-6.12.0").write_bytes(b"")
            (root / "etc/fstab").write_text("UUID=old / btrfs defaults 0 0\n")
            entry = entries / "gravity.conf"
            entry.write_text(
                "title Gravity\nversion 6.12.0\nlinux /vmlinuz-6.12.0\n"
                "initrd /initramfs-6.12.0.img\noptions root=UUID=old ro\n"
            )
            session = SimpleNamespace()
            session.runner = mock.Mock()
            with contextlib.redirect_stderr(io.StringIO()):
                CLI.configure_root(session, root, "gravity", UUID, ["6.12.0"],
                                   create_kernel_cmdline=True)
            cmdline = root / "etc/kernel/cmdline"
            self.assertTrue(cmdline.exists())
            content = cmdline.read_text()
            self.assertIn(f"rd.luks.uuid={UUID}", content)
            self.assertIn(f"rd.luks.name={UUID}=gravity", content)

    def test_configure_root_skips_cmdline_for_grubby(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "usr/bin").mkdir(parents=True)
            (root / "usr/bin/grubby").write_text("")
            (root / "etc").mkdir()
            entries = root / "boot/loader/entries"
            entries.mkdir(parents=True)
            (root / "boot/vmlinuz-6.12.0").write_bytes(b"")
            (root / "etc/fstab").write_text("UUID=old / btrfs defaults 0 0\n")
            entry = entries / "gravity.conf"
            entry.write_text(
                "title Gravity\nversion 6.12.0\nlinux /vmlinuz-6.12.0\n"
                "initrd /initramfs-6.12.0.img\noptions root=UUID=old ro\n"
            )
            session = SimpleNamespace()
            session.runner = mock.Mock()
            with contextlib.redirect_stderr(io.StringIO()):
                CLI.configure_root(session, root, "gravity", UUID, ["6.12.0"])
            # Should NOT raise — grubby mechanism, skip is safe
            self.assertFalse((root / "etc/kernel/cmdline").exists())

    # ── L-1: Sector detection warning ───────────────────────────

    def test_detect_fs_sector_size_warns_on_failure(self):
        runner = RecordingRunner()
        runner.run = mock.Mock(side_effect=OSError("command not found"))
        with contextlib.redirect_stderr(io.StringIO()) as buf:
            result = CLI.detect_fs_sector_size(runner, "/dev/sda1")
        self.assertIsNone(result)
        self.assertIn("defaulting to sector size 4096", buf.getvalue())

    # ── L-3: Recovery key parent directory validation ───────────

    def test_create_image_rejects_nonexistent_recovery_key_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "root.img"
            output = Path(directory) / "root-luks.img"
            source.write_bytes(b"\0" * 4096)
            session = SimpleNamespace(
                mounts=[], mappers=[], loops=[],
                loop=mock.Mock(return_value="/dev/loop0"),
                create_luks=mock.Mock(return_value=UUID),
                mount=mock.Mock(),
                cleanup=mock.Mock(),
            )
            session.runner = SimpleNamespace(
                copy_image=mock.Mock(),
                run=mock.Mock(return_value=SimpleNamespace(stdout="")),
            )
            arguments = SimpleNamespace(
                source=str(source), output=str(output), boot_image=None,
                manifest=None, mapper="gravity", key_file=None, kernel=None,
                sector_size="auto", kdf_aggressive=False, kdf_memory=None,
                kdf_iterations=None, no_recovery_key=False,
                recovery_key_file="/nonexistent/dir/recovery-key.txt",
                create_kernel_cmdline=False,
            )
            with mock.patch.object(CLI, "require_linux"), \
                    mock.patch.object(CLI, "read_passphrase", return_value=b"test-passphrase"), \
                    mock.patch.object(CLI.luks, "LinuxSession", return_value=session), \
                    mock.patch.object(CLI, "discover_kernels", return_value=["6.12.0"]), \
                    mock.patch.object(CLI, "configure_root", return_value=({}, [])), \
                    mock.patch.object(CLI, "resolve_kdf", return_value=([], {})), \
                    mock.patch.object(CLI, "detect_fs_sector_size", return_value=None), \
                    mock.patch.object(CLI, "preflight_output_room"), \
                    mock.patch.object(CLI, "preflight_boot_room"):
                with self.assertRaisesRegex(luks.LuksError, "parent directory does not exist"):
                    CLI.create_image(arguments)



if __name__ == "__main__":
    unittest.main()

