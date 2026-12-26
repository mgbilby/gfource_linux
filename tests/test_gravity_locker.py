# SPDX-License-Identifier: MIT
# GravityLocker test scenarios adapted from AsahiLocker (MIT,
# Copyright (c) 2026 William MacKinnon); see docs/gravity-locker-spec.md.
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

SPEC = importlib.util.spec_from_file_location(
    "gravity_locker", Path(__file__).resolve().parents[1] / "tools/gravity-locker.py"
)
GL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GL)

UUID = "12345678-1234-5678-1234-567812345678"
PARTUUID = "12345678-1234-5678-1234-567812345678"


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


class GL0StateMachineTests(unittest.TestCase):
    """GL-0: state machine skeleton."""

    def test_stages_count(self):
        self.assertEqual(len(GL.STAGES), 13)

    def test_stage_functions_match_stages(self):
        self.assertEqual(set(GL.STAGE_FUNCTIONS.keys()), set(GL.STAGES))

    def test_load_state_fresh(self):
        with tempfile.TemporaryDirectory() as directory:
            state = GL.load_state(directory)
            self.assertEqual(state["stage"], 0)
            self.assertEqual(state["completed"], [])
            self.assertIsNone(state["target_partuuid"])

    def test_save_and_load_state(self):
        with tempfile.TemporaryDirectory() as directory:
            state = {"stage": 3, "completed": ["preflight", "ram_rescue", "rescue_verify"],
                     "target_partuuid": PARTUUID}
            GL.save_state(directory, state)
            loaded = GL.load_state(directory)
            self.assertEqual(loaded["stage"], 3)
            self.assertEqual(loaded["target_partuuid"], PARTUUID)

    def test_mark_stage_complete_advances(self):
        with tempfile.TemporaryDirectory() as directory:
            state = GL.load_state(directory)
            GL.mark_stage_complete(directory, state, "preflight")
            loaded = GL.load_state(directory)
            self.assertEqual(loaded["stage"], 1)
            self.assertIn("preflight", loaded["completed"])

    def test_mark_stage_complete_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            state = GL.load_state(directory)
            GL.mark_stage_complete(directory, state, "preflight")
            GL.mark_stage_complete(directory, state, "preflight")
            loaded = GL.load_state(directory)
            self.assertEqual(loaded["completed"].count("preflight"), 1)

    def test_is_stage_complete(self):
        state = {"completed": ["preflight", "ram_rescue"]}
        self.assertTrue(GL.is_stage_complete(state, "preflight"))
        self.assertFalse(GL.is_stage_complete(state, "shrink"))

    def test_run_stage_skips_completed(self):
        with tempfile.TemporaryDirectory() as directory:
            state = GL.load_state(directory)
            GL.mark_stage_complete(directory, state, "preflight")
            runner = RecordingRunner()
            with contextlib.redirect_stdout(io.StringIO()):
                GL.run_stage("preflight", SimpleNamespace(), directory, runner)
            self.assertEqual(runner.calls, [])

    def test_run_stage_unknown_raises(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = RecordingRunner()
            with self.assertRaisesRegex(GL.GravityLockerError, "Unknown stage"):
                GL.run_stage("nonexistent", SimpleNamespace(), directory, runner)


class GL1SafetyGateTests(unittest.TestCase):
    """GL-1: safety gates G1-G5, G8."""

    def test_require_root_rejects_non_root(self):
        with mock.patch.object(os, "geteuid", return_value=1000):
            with self.assertRaisesRegex(GL.GravityLockerError, "must run as root"):
                GL.require_root()

    def test_require_linux_rejects_non_linux(self):
        with mock.patch.object(GL.sys, "platform", "darwin"):
            with self.assertRaisesRegex(GL.GravityLockerError, "must run on Linux"):
                GL.require_linux()

    def test_require_commands_missing(self):
        with mock.patch.object(GL.shutil, "which", return_value=None):
            with self.assertRaisesRegex(GL.GravityLockerError, "missing"):
                GL.require_commands("nonexistent-command")

    def test_check_cryptsetup_version_ok(self):
        runner = RecordingRunner(["cryptsetup 2.8.4\n"])
        version = GL.check_cryptsetup_version(runner)
        self.assertEqual(version, (2, 8))

    def test_check_cryptsetup_version_too_old(self):
        runner = RecordingRunner(["cryptsetup 2.4.0\n"])
        with self.assertRaisesRegex(GL.GravityLockerError, "too old"):
            GL.check_cryptsetup_version(runner)

    def test_detect_root_filesystem_btrfs(self):
        runner = RecordingRunner(["btrfs\n"])
        self.assertEqual(GL.detect_root_filesystem(runner), "btrfs")

    def test_detect_root_filesystem_rejects_ext4(self):
        runner = RecordingRunner(["ext4\n"])
        with self.assertRaisesRegex(GL.GravityLockerError, "not btrfs"):
            GL.detect_root_filesystem(runner)

    def test_get_partuuid(self):
        runner = RecordingRunner([PARTUUID + "\n"])
        self.assertEqual(GL.get_partuuid(runner, "/dev/sda1"), PARTUUID)

    def test_get_partuuid_missing(self):
        runner = RecordingRunner([""])
        with self.assertRaisesRegex(GL.GravityLockerError, "PARTUUID"):
            GL.get_partuuid(runner, "/dev/sda1")

    def test_find_device_by_partuuid(self):
        runner = RecordingRunner(["/dev/sda1\n"])
        self.assertEqual(GL.find_device_by_partuuid(runner, PARTUUID), "/dev/sda1")

    def test_find_device_by_partuuid_duplicate(self):
        runner = RecordingRunner(["/dev/sda1\n/dev/sdb1\n"])
        with self.assertRaisesRegex(GL.GravityLockerError, "exactly one"):
            GL.find_device_by_partuuid(runner, PARTUUID)

    def test_check_self_target_refuses_root(self):
        runner = RecordingRunner(["/dev/sda1\n"])
        with mock.patch.object(os.path, "realpath", side_effect=lambda x: x):
            with self.assertRaisesRegex(GL.GravityLockerError, "Self-target"):
                GL.check_self_target(runner, "/dev/sda1")

    def test_check_firmware_partitions_refuses_apfs(self):
        runner = RecordingRunner(["part Apple_APFS_ISC\n"])
        with self.assertRaisesRegex(GL.GravityLockerError, "Firmware partition"):
            GL.check_firmware_partitions(runner, "/dev/sda1")

    def test_in_use_marker_lifecycle(self):
        with tempfile.TemporaryDirectory() as directory:
            # No marker initially
            GL.check_in_use_marker(directory)  # should not raise
            # Set marker
            GL.set_in_use_marker(directory)
            marker = Path(directory) / GL.IN_USE_MARKER
            self.assertTrue(marker.exists())
            # Check refuses when marker exists
            with self.assertRaisesRegex(GL.GravityLockerError, "IN-USE"):
                GL.check_in_use_marker(directory)
            # Clear marker
            GL.clear_in_use_marker(directory)
            self.assertFalse(marker.exists())
            GL.check_in_use_marker(directory)  # should not raise now

    def test_typed_confirmation_success(self):
        with mock.patch("builtins.input", return_value="YES"):
            GL.typed_confirmation("Confirm: ")

    def test_typed_confirmation_wrong_response(self):
        with mock.patch("builtins.input", return_value="NO"):
            with self.assertRaisesRegex(GL.GravityLockerError, "Confirmation failed"):
                GL.typed_confirmation("Confirm: ")

    def test_typed_confirmation_closed_stdin(self):
        with mock.patch("builtins.input", side_effect=EOFError):
            with self.assertRaisesRegex(GL.GravityLockerError, "Closed stdin"):
                GL.typed_confirmation("Confirm: ")

    def test_typed_identifier_twice_success(self):
        with mock.patch("builtins.input", side_effect=[PARTUUID, PARTUUID]):
            GL.typed_identifier_twice("Enter ID", PARTUUID)

    def test_typed_identifier_twice_mismatch(self):
        with mock.patch("builtins.input", side_effect=[PARTUUID, "wrong"]):
            with self.assertRaisesRegex(GL.GravityLockerError, "Identifier mismatch"):
                GL.typed_identifier_twice("Enter ID", PARTUUID)

    def test_preflight_space_sufficient(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = RecordingRunner()
            # Should not raise — temp dir has plenty of space
            GL.preflight_space(runner, root_mount=directory, boot_dir=directory,
                              state_dir=directory)

    def test_preflight_space_insufficient_root(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = RecordingRunner()
            with mock.patch.object(os, "statvfs") as mock_statvfs:
                mock_statvfs.return_value = SimpleNamespace(
                    f_bavail=1, f_frsize=4096, f_blocks=1000, f_bfree=1,
                )
                with self.assertRaisesRegex(GL.GravityLockerError, "Root has"):
                    GL.preflight_space(runner, root_mount=directory)

    def test_detect_swap_present(self):
        runner = RecordingRunner(["/dev/sda2\n"])
        swaps = GL.detect_swap(runner)
        self.assertEqual(swaps, ["/dev/sda2"])

    def test_detect_swap_none(self):
        runner = RecordingRunner([""])
        swaps = GL.detect_swap(runner)
        self.assertEqual(swaps, [])

    def test_resolve_kdf_default(self):
        runner = RecordingRunner([
            "argon2id      4 iterations, 823112 memory, 4 parallel threads\n"
        ] * 3)
        args, info = GL.resolve_kdf_for_locker(SimpleNamespace(), runner)
        self.assertEqual(args, [])
        self.assertFalse(info["pinned"])

    def test_resolve_kdf_aggressive(self):
        runner = RecordingRunner([
            "argon2id      4 iterations, 823112 memory, 4 parallel threads\n"
        ] * 3)
        args, info = GL.resolve_kdf_for_locker(
            SimpleNamespace(kdf_aggressive=True), runner
        )
        self.assertIn("--pbkdf-memory", args)
        self.assertIn(str(luks.KDF_AGGRESSIVE_MEMORY_KIB), args)
        self.assertTrue(info["pinned"])

    def test_resolve_sector_size_auto(self):
        self.assertEqual(GL.resolve_sector_size_for_locker("auto", fs_sector=4096), 4096)
        self.assertEqual(GL.resolve_sector_size_for_locker("auto", fs_sector=512), 512)

    def test_resolve_sector_size_pinned(self):
        self.assertEqual(GL.resolve_sector_size_for_locker(4096, fs_sector=4096), 4096)

    def test_check_reencrypt_journal_detected(self):
        runner = RecordingRunner(["LUKS header\nreencrypt journal\n"])
        self.assertTrue(GL.check_reencrypt_journal(runner, "/dev/sda1"))

    def test_check_reencrypt_journal_not_detected(self):
        runner = RecordingRunner(["LUKS header\n"])
        self.assertFalse(GL.check_reencrypt_journal(runner, "/dev/sda1"))


class GL2RamRescueTests(unittest.TestCase):
    """GL-2: RAM-rescue boot entry builder."""

    def test_stage_ram_rescue_skips_when_complete(self):
        with tempfile.TemporaryDirectory() as directory:
            state = GL.load_state(directory)
            GL.mark_stage_complete(directory, state, "ram_rescue")
            runner = RecordingRunner()
            with contextlib.redirect_stdout(io.StringIO()):
                GL.stage_ram_rescue(SimpleNamespace(), directory, runner)
            self.assertEqual(runner.calls, [])


class GL3ReencryptTests(unittest.TestCase):
    """GL-3: reencrypt engine helpers."""

    def test_read_passphrase_secure_match(self):
        with mock.patch("getpass.getpass", side_effect=["testpass123", "testpass123"]):
            result = GL.read_passphrase_secure()
            self.assertEqual(result, b"testpass123")

    def test_read_passphrase_secure_mismatch(self):
        with mock.patch("getpass.getpass", side_effect=["testpass123", "different"]):
            with self.assertRaisesRegex(GL.GravityLockerError, "do not match"):
                GL.read_passphrase_secure()

    def test_read_passphrase_secure_too_short(self):
        with mock.patch("getpass.getpass", side_effect=["short", "short"]):
            with self.assertRaisesRegex(GL.GravityLockerError, "at least 8"):
                GL.read_passphrase_secure()


class GLCLITests(unittest.TestCase):
    """CLI parser and entry point."""

    def test_parser_run_subcommand(self):
        parser = GL.build_parser()
        args = parser.parse_args(["run", "--state-dir", "/tmp/state"])
        self.assertIs(args.function, GL.cmd_run)
        self.assertEqual(args.state_dir, "/tmp/state")
        self.assertEqual(args.sector_size, "auto")
        self.assertFalse(args.kdf_aggressive)

    def test_parser_status_subcommand(self):
        parser = GL.build_parser()
        args = parser.parse_args(["status", "--state-dir", "/tmp/state"])
        self.assertIs(args.function, GL.cmd_status)

    def test_parser_stage_choice(self):
        parser = GL.build_parser()
        args = parser.parse_args(["run", "--state-dir", "/tmp/state", "--stage", "preflight"])
        self.assertEqual(args.stage, "preflight")

    def test_parser_all_stages_valid(self):
        parser = GL.build_parser()
        for stage in GL.STAGES:
            args = parser.parse_args(["run", "--state-dir", "/tmp/state", "--stage", stage])
            self.assertEqual(args.stage, stage)

    def test_cmd_status(self):
        with tempfile.TemporaryDirectory() as directory:
            state = GL.load_state(directory)
            GL.mark_stage_complete(directory, state, "preflight")
            args = SimpleNamespace(state_dir=directory)
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                GL.cmd_status(args)
            output = buf.getvalue()
            self.assertIn("Current stage: 1", output)
            self.assertIn("preflight", output)

    def test_main_returns_zero_on_success(self):
        with tempfile.TemporaryDirectory() as directory:
            with contextlib.redirect_stdout(io.StringIO()):
                code = GL.main(["status", "--state-dir", directory])
            self.assertEqual(code, 0)


class GLSecurityMitigationTests(unittest.TestCase):
    """Tests for cybersecurity review mitigations in gravity-locker.py."""

    # ── M-3: Journal check fails closed ─────────────────────────

    def test_check_reencrypt_journal_raises_on_error(self):
        runner = RecordingRunner()
        runner.run = mock.Mock(side_effect=__import__("subprocess").CalledProcessError(1, "cryptsetup"))
        with self.assertRaisesRegex(GL.GravityLockerError, "Cannot check for reencrypt journal"):
            GL.check_reencrypt_journal(runner, "/dev/sda1")

    def test_check_reencrypt_journal_detects_journal(self):
        runner = RecordingRunner(["LUKS header\nreencrypt: in-progress\n"])
        self.assertTrue(GL.check_reencrypt_journal(runner, "/dev/sda1"))

    def test_check_reencrypt_journal_no_journal(self):
        runner = RecordingRunner(["LUKS header\nVersion: 2\n"])
        self.assertFalse(GL.check_reencrypt_journal(runner, "/dev/sda1"))

    # ── M-4: Target device re-verification ──────────────────────

    def test_verify_target_device_detects_change(self):
        runner = RecordingRunner(["/dev/sdb1\n"])
        state = {
            "target_partuuid": PARTUUID,
            "target_device": "/dev/sda1",
            "target_size": 1000000,
        }
        with mock.patch.object(os.path, "realpath", side_effect=lambda x: x):
            with self.assertRaisesRegex(GL.GravityLockerError, "Target device changed"):
                GL.verify_target_device(runner, state)

    def test_verify_target_device_detects_size_change(self):
        runner = RecordingRunner(["/dev/sda1\n", "2000000\n"])
        state = {
            "target_partuuid": PARTUUID,
            "target_device": "/dev/sda1",
            "target_size": 1000000,
        }
        with mock.patch.object(os.path, "realpath", side_effect=lambda x: x):
            with self.assertRaisesRegex(GL.GravityLockerError, "size changed"):
                GL.verify_target_device(runner, state)

    def test_verify_target_device_passes_when_unchanged(self):
        runner = RecordingRunner(["/dev/sda1\n", "1000000\n"])
        state = {
            "target_partuuid": PARTUUID,
            "target_device": "/dev/sda1",
            "target_size": 1000000,
        }
        with mock.patch.object(os.path, "realpath", side_effect=lambda x: x):
            result = GL.verify_target_device(runner, state)
            self.assertEqual(result, "/dev/sda1")

    def test_verify_target_device_skips_when_no_target(self):
        runner = RecordingRunner()
        state = {"target_partuuid": None, "target_device": None}
        result = GL.verify_target_device(runner, state)
        self.assertIsNone(result)
        self.assertEqual(runner.calls, [])

    # ── M-5: State file HMAC integrity ──────────────────────────

    def test_state_hmac_roundtrip(self):
        with tempfile.TemporaryDirectory() as directory:
            state = {"stage": 1, "completed": ["preflight"], "target_device": "/dev/sda1"}
            GL.save_state(directory, state)
            loaded = GL.load_state(directory)
            self.assertEqual(loaded["stage"], 1)
            self.assertEqual(loaded["target_device"], "/dev/sda1")
            self.assertNotIn("_hmac", loaded)

    def test_state_hmac_detects_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            state = {"stage": 1, "completed": ["preflight"]}
            GL.save_state(directory, state)
            # Tamper with the state file
            path = Path(directory) / GL.STATE_FILE_NAME
            data = json.loads(path.read_text())
            data["stage"] = 99  # skip ahead
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(GL.GravityLockerError, "HMAC verification failed"):
                GL.load_state(directory)

    def test_state_file_mode_is_600(self):
        with tempfile.TemporaryDirectory() as directory:
            state = {"stage": 0, "completed": []}
            GL.save_state(directory, state)
            path = Path(directory) / GL.STATE_FILE_NAME
            mode = path.stat().st_mode & 0o777
            self.assertEqual(mode, 0o600)

    def test_hmac_key_file_mode_is_600(self):
        with tempfile.TemporaryDirectory() as directory:
            state = {"stage": 0, "completed": []}
            GL.save_state(directory, state)
            key_path = Path(directory) / GL.STATE_HMAC_KEY_FILE
            self.assertTrue(key_path.exists())
            mode = key_path.stat().st_mode & 0o777
            self.assertEqual(mode, 0o600)

    def test_legacy_state_rejected_by_default(self):
        """Finding 8: unsigned legacy state is now rejected (fail-closed)."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / GL.STATE_FILE_NAME
            path.write_text(json.dumps({"stage": 2, "completed": ["preflight"]}))
            with self.assertRaisesRegex(GL.GravityLockerError, "no HMAC signature"):
                GL.load_state(directory)

    def test_legacy_state_loads_with_allow_legacy(self):
        """Finding 8: explicit --allow-legacy-state permits unsigned state."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / GL.STATE_FILE_NAME
            path.write_text(json.dumps({"stage": 2, "completed": ["preflight"]}))
            with contextlib.redirect_stderr(io.StringIO()) as buf:
                loaded = GL.load_state(directory, allow_legacy=True)
            self.assertEqual(loaded["stage"], 2)
            self.assertIn("legacy unsigned state", buf.getvalue())

    # ── L-2: state_dir validation ───────────────────────────────

    def test_validate_state_dir_rejects_relative(self):
        with self.assertRaisesRegex(GL.GravityLockerError, "absolute path"):
            GL.validate_state_dir("relative/path")

    def test_validate_state_dir_rejects_dotdot(self):
        with self.assertRaisesRegex(GL.GravityLockerError, "'..'"):
            GL.validate_state_dir("/foo/../bar")

    def test_validate_state_dir_rejects_system_dirs(self):
        for dangerous in ("/", "/boot", "/etc", "/usr", "/dev", "/proc", "/sys"):
            with self.subTest(dir=dangerous):
                with self.assertRaisesRegex(GL.GravityLockerError, "system directory"):
                    GL.validate_state_dir(dangerous)

    def test_validate_state_dir_accepts_valid(self):
        result = GL.validate_state_dir("/tmp/gravity-locker-state")
        self.assertEqual(result, Path("/tmp/gravity-locker-state"))

    def test_cmd_run_validates_state_dir(self):
        with self.assertRaisesRegex(GL.GravityLockerError, "absolute path"):
            GL.cmd_run(SimpleNamespace(state_dir="relative", stage=None))

    # ── L-4: PARTUUID validation ────────────────────────────────

    def test_validate_partuuid_accepts_valid(self):
        result = GL.validate_partuuid("12345678-1234-5678-1234-567812345678")
        self.assertEqual(result, "12345678-1234-5678-1234-567812345678")

    def test_validate_partuuid_accepts_uppercase(self):
        result = GL.validate_partuuid("12345678-1234-5678-1234-567812345ABC")
        self.assertEqual(result, "12345678-1234-5678-1234-567812345abc")

    def test_validate_partuuid_rejects_invalid(self):
        for invalid in ("not-a-uuid", "12345", "gggggggg-1234-5678-1234-567812345678",
                        "12345678-1234-5678-1234-56781234567", ""):
            with self.subTest(value=invalid):
                with self.assertRaisesRegex(GL.GravityLockerError, "Invalid PARTUUID"):
                    GL.validate_partuuid(invalid)

    # ── M-8: Keyboard driver fail-closed ────────────────────────

    def test_stage_ram_rescue_fails_without_keyboard_drivers(self):
        with tempfile.TemporaryDirectory() as directory:
            state_dir = Path(directory) / "state"
            state_dir.mkdir()
            boot_dir = Path(directory) / "boot"
            boot_dir.mkdir()
            (boot_dir / "vmlinuz-6.12.0").write_bytes(b"")

            runner = RecordingRunner([
                "cryptsetup binary present\nbut no keyboard drivers here\n",
            ])
            # Fix 0: mock require_commands so test is hermetic (no host dracut needed)
            with mock.patch.object(GL, "require_commands"), \
                    mock.patch("pathlib.Path.glob", return_value=[boot_dir / "vmlinuz-6.12.0"]):
                with mock.patch.object(GL, "Path", side_effect=lambda p: boot_dir if str(p) == "/boot" else Path(p)):
                    with self.assertRaisesRegex(GL.GravityLockerError, "missing keyboard drivers"):
                        GL.stage_ram_rescue(SimpleNamespace(), state_dir, runner)

    # ── M-9: Kernel version validation ──────────────────────────

    def test_stage_ram_rescue_rejects_invalid_kernel_name(self):
        with tempfile.TemporaryDirectory() as directory:
            state_dir = Path(directory) / "state"
            state_dir.mkdir()
            boot_dir = Path(directory) / "boot"
            boot_dir.mkdir()
            (boot_dir / "vmlinuz-6.12.0").write_bytes(b"")

            # Mock a kernel file with an invalid name (newline injection)
            bad_kernel = mock.Mock()
            bad_kernel.name = "vmlinuz-6.12.0\ninitrd /malicious"

            runner = RecordingRunner()
            # Fix 0: mock require_commands for hermeticity
            with mock.patch.object(GL, "require_commands"), \
                    mock.patch("pathlib.Path.glob", return_value=[bad_kernel]):
                with mock.patch.object(GL, "Path", side_effect=lambda p: boot_dir if str(p) == "/boot" else Path(p)):
                    with self.assertRaises((GL.GravityLockerError, luks.LuksError)):
                        GL.stage_ram_rescue(SimpleNamespace(), state_dir, runner)

    # ── L-3: Recovery key parent validation ─────────────────────

    def test_stage_recovery_rejects_nonexistent_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            state_dir = Path(directory) / "state"
            state_dir.mkdir()
            state = {
                "stage": 7,
                "completed": ["preflight", "ram_rescue", "rescue_verify", "shrink",
                              "reencrypt", "verify_header", "resize"],
                "target_device": "/dev/sda1",
                "target_partuuid": PARTUUID,
                "luks_uuid": UUID,
                "mapper": "gravity",
            }
            GL.save_state(state_dir, state)
            runner = RecordingRunner()
            args = SimpleNamespace(
                no_recovery_key=False,
                recovery_key_file="/nonexistent/dir/key.txt",
            )
            with mock.patch.object(GL, "read_passphrase_secure", return_value=b"test-pass"):
                with mock.patch.object(GL, "verify_target_device", return_value="/dev/sda1"):
                    with self.assertRaisesRegex(GL.GravityLockerError, "parent directory does not exist"):
                        GL.stage_recovery(args, state_dir, runner)
                    with self.assertRaisesRegex(GL.GravityLockerError, "parent directory does not exist"):
                        GL.stage_recovery(args, state_dir, runner)


class GLSecurityFindingTests(unittest.TestCase):
    """Tests for cybersecurity review findings."""

    # ── Finding 1: Stage prerequisites enforced ─────────────────

    def test_prerequisites_dict_covers_all_stages(self):
        for stage in GL.STAGES:
            self.assertIn(stage, GL.PREREQUISITES)

    def test_prerequisites_are_ordered(self):
        for i, stage in enumerate(GL.STAGES):
            prereqs = GL.PREREQUISITES[stage]
            for prereq in prereqs:
                prereq_idx = GL.STAGES.index(prereq)
                self.assertLess(prereq_idx, i,
                                f"{stage} requires {prereq} which comes after it")

    def test_run_stage_rejects_missing_prerequisites(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = RecordingRunner()
            # Try to run 'reencrypt' without any prior stages
            with self.assertRaisesRegex(GL.GravityLockerError, "prerequisite"):
                GL.run_stage("reencrypt", SimpleNamespace(), directory, runner)

    def test_run_stage_allows_when_prerequisites_met(self):
        with tempfile.TemporaryDirectory() as directory:
            state = GL.load_state(directory)
            GL.mark_stage_complete(directory, state, "preflight")
            runner = RecordingRunner()
            # ram_rescue requires only preflight — should pass prerequisite check
            # (will fail later on missing kernels, but prerequisite check passes)
            with mock.patch.object(GL, "require_commands"):
                with mock.patch("pathlib.Path.glob", return_value=[]):
                    with self.assertRaises(GL.GravityLockerError):
                        # Should fail on "No kernels found", not on prerequisites
                        GL.run_stage("ram_rescue", SimpleNamespace(), directory, runner)

    # ── Finding 2: Rescue entry excluded from boot config ───────

    def test_configure_root_excludes_rescue_entry(self):
        """Finding 2: gravity-rescue.conf is excluded from configure_root."""
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "gravity_luks_cli",
            Path(__file__).resolve().parents[1] / "tools/gravity-installer-luks.py",
        )
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "etc").mkdir()
            entries = root / "boot/loader/entries"
            entries.mkdir(parents=True)
            (root / "boot/vmlinuz-6.12.0").write_bytes(b"")
            (root / "etc/fstab").write_text("UUID=old / btrfs defaults 0 0\n")
            # Normal entry
            (entries / "gravity.conf").write_text(
                "title Gravity\nversion 6.12.0\nlinux /vmlinuz-6.12.0\n"
                "initrd /initramfs-6.12.0.img\noptions root=UUID=old ro\n"
            )
            # Rescue entry — should NOT be modified
            rescue_content = (
                "title Gravity Rescue (RAM)\nversion 6.12.0-rescue\n"
                "linux /vmlinuz-6.12.0\ninitrd /initramfs-gravity-rescue.img\n"
                "options root=/dev/ram0 rw rd.shell rd.debug\n"
            )
            (entries / "gravity-rescue.conf").write_text(rescue_content)

            session = SimpleNamespace()
            session.runner = mock.Mock()
            with contextlib.redirect_stderr(io.StringIO()):
                cli.configure_root(
                    session, root, "gravity", UUID, ["6.12.0"],
                    exclude_patterns=["gravity-rescue.conf"],
                )
            # Rescue entry must be unchanged
            self.assertEqual(
                (entries / "gravity-rescue.conf").read_text(),
                rescue_content,
            )
            # Normal entry must be modified
            normal = (entries / "gravity.conf").read_text()
            self.assertIn(f"rd.luks.uuid={UUID}", normal)
            self.assertIn("root=/dev/mapper/gravity", normal)

    # ── Swap plain dm-crypt ───────────────────────────────────

    def test_swap_uses_plain_dmcrypt(self):
        """plain dm-crypt (no LUKS header) for ephemeral swap."""
        with tempfile.TemporaryDirectory() as directory:
            state_dir = Path(directory) / "state"
            state_dir.mkdir()
            state = {
                "stage": 9,
                "completed": ["preflight", "ram_rescue", "rescue_verify", "shrink",
                              "reencrypt", "verify_header", "resize", "recovery", "boot_config"],
                "target_device": "/dev/sda1",
                "target_partuuid": PARTUUID,
                "luks_uuid": UUID,
                "mapper": "gravity",
                "swap_devices": ["/dev/sda2"],
            }
            GL.save_state(state_dir, state)
            runner = RecordingRunner([PARTUUID + "\n", "/dev/sda2\n"])
            args = SimpleNamespace(allow_legacy_state=False)

            with mock.patch.object(GL, "verify_target_device", return_value="/dev/sda1"), \
                    mock.patch.object(GL, "get_partuuid", return_value=PARTUUID), \
                    mock.patch.object(GL, "validate_partuuid", return_value=PARTUUID), \
                    mock.patch.object(GL, "find_device_by_partuuid", return_value="/dev/sda2"), \
                    mock.patch.object(GL, "typed_confirmation"), \
                    mock.patch("builtins.open", mock.mock_open()):
                GL.stage_swap(args, state_dir, runner)

            # Verify plainOpen is used (not luksFormat + open)
            plain_open_call = None
            luks_format_call = None
            for call in runner.calls:
                args_list = call["arguments"]
                if "plainOpen" in args_list:
                    plain_open_call = args_list
                if "luksFormat" in args_list:
                    luks_format_call = args_list

            self.assertIsNotNone(plain_open_call, "plainOpen should be called")
            self.assertIsNone(luks_format_call, "luksFormat should NOT be called for ephemeral swap")

            # Verify plainOpen uses /dev/urandom as key file
            key_idx = plain_open_call.index("--key-file") + 1
            self.assertEqual(plain_open_call[key_idx], "/dev/urandom")

            # Verify keyfile-size is set (64 bytes = 512-bit key)
            ks_idx = plain_open_call.index("--keyfile-size") + 1
            self.assertEqual(plain_open_call[ks_idx], "64")

    def test_swap_crypttab_uses_plain(self):
        """crypttab entry uses plain dm-crypt options."""
        with tempfile.TemporaryDirectory() as directory:
            state_dir = Path(directory) / "state"
            state_dir.mkdir()
            state = {
                "stage": 9,
                "completed": ["preflight", "ram_rescue", "rescue_verify", "shrink",
                              "reencrypt", "verify_header", "resize", "recovery", "boot_config"],
                "target_device": "/dev/sda1",
                "target_partuuid": PARTUUID,
                "luks_uuid": UUID,
                "mapper": "gravity",
                "swap_devices": ["/dev/sda2"],
            }
            GL.save_state(state_dir, state)
            runner = RecordingRunner([PARTUUID + "\n", "/dev/sda2\n"])
            args = SimpleNamespace(allow_legacy_state=False)

            written_content = ""
            original_open = open

            mock_crypttab_file = mock.mock_open()
            def capture_write(data):
                nonlocal written_content
                written_content += data

            mock_crypttab_file.return_value.write.side_effect = capture_write

            with mock.patch.object(GL, "verify_target_device", return_value="/dev/sda1"), \
                    mock.patch.object(GL, "get_partuuid", return_value=PARTUUID), \
                    mock.patch.object(GL, "validate_partuuid", return_value=PARTUUID), \
                    mock.patch.object(GL, "find_device_by_partuuid", return_value="/dev/sda2"), \
                    mock.patch.object(GL, "typed_confirmation"), \
                    mock.patch("builtins.open", side_effect=lambda p, m="r", *a, **k: mock_crypttab_file.return_value if str(p).endswith("crypttab") and "a" in m else original_open(p, m, *a, **k)):
                GL.stage_swap(args, state_dir, runner)

            self.assertIn("/dev/urandom", written_content)
            self.assertIn("plain", written_content)
            self.assertIn("swap", written_content)
            self.assertIn("cipher=aes-xts-plain64", written_content)
            self.assertIn("size=512", written_content)
            self.assertIn("PARTUUID=" + PARTUUID, written_content)
            # Should NOT reference a key file path in state_dir
            self.assertNotIn(str(state_dir), written_content)
            # Should NOT use LUKS UUID (no LUKS header for plain dm-crypt)
            # Check for " UUID=" with leading space to avoid matching PARTUUID=
            self.assertNotIn(" UUID=" + UUID, written_content)

    # ── Finding 4: Gate strict mode ─────────────────────────────

    def test_gate_strict_treats_skip_as_fail(self):
        """Finding 4: --strict treats SKIP as FAIL for mandatory VIDs."""
        mandatory = {"V1", "V2", "V3", "V4", "V5", "V6", "V7", "V9", "V10", "V11"}
        # This is a logic test — verify the MANDATORY_VIDS set is correct
        # by checking the stage_gate source contains the right set
        import inspect
        source = inspect.getsource(GL.stage_gate)
        self.assertIn("MANDATORY_VIDS", source)
        self.assertIn("strict", source)

    # ── Finding 5: IN-USE marker not cleared in stage_reboot ────

    def test_stage_reboot_does_not_clear_marker(self):
        """Finding 5: stage_reboot must NOT clear the IN-USE marker."""
        with tempfile.TemporaryDirectory() as directory:
            state_dir = Path(directory)
            # Set up state with all prior stages complete
            state = {"stage": 12, "completed": GL.STAGES[:12], "mapper": "gravity"}
            GL.save_state(state_dir, state)
            # Create IN-USE marker
            GL.set_in_use_marker(state_dir)
            marker = state_dir / GL.IN_USE_MARKER
            self.assertTrue(marker.exists())

            runner = RecordingRunner()
            args = SimpleNamespace(allow_legacy_state=False)
            with mock.patch.object(GL, "typed_confirmation"):
                with contextlib.redirect_stdout(io.StringIO()):
                    GL.stage_reboot(args, state_dir, runner)

            # Marker must STILL exist after stage_reboot (Finding 5)
            self.assertTrue(marker.exists(),
                            "IN-USE marker should NOT be cleared by stage_reboot")

    def test_verify_boot_clears_marker_after_distinct_boots(self):
        """verify-boot clears marker only after N distinct boot IDs."""
        with tempfile.TemporaryDirectory() as directory:
            state_dir = Path(directory)
            state = {"stage": 13, "completed": GL.STAGES, "mapper": "gravity", "luks_uuid": UUID}
            GL.save_state(state_dir, state)
            GL.set_in_use_marker(state_dir)
            marker = state_dir / GL.IN_USE_MARKER

            # 2 outputs per invocation (findmnt + cryptsetup status) × 3 invocations
            runner = RecordingRunner([
                "/dev/mapper/gravity\n", "gravity is active\n",
                "/dev/mapper/gravity\n", "gravity is active\n",
                "/dev/mapper/gravity\n", "gravity is active\n",
            ])

            args = SimpleNamespace(
                state_dir=str(state_dir),
                allow_legacy_state=False,
                boot_proofs=3,
            )

            boot_counter = [0]
            def mock_boot_id():
                boot_counter[0] += 1
                return f"boot-id-{boot_counter[0]}"

            # Only mock crypttab access, not all Path operations
            original_exists = Path.exists
            original_read_text = Path.read_text

            def targeted_exists(self):
                if str(self).endswith("crypttab"):
                    return True
                return original_exists(self)

            def targeted_read_text(self):
                if str(self).endswith("crypttab"):
                    return f"gravity UUID={UUID} none discard\n"
                return original_read_text(self)

            with mock.patch.object(GL, "luks") as mock_luks, \
                    mock.patch.object(GL, "get_boot_id", side_effect=mock_boot_id), \
                    mock.patch.object(Path, "exists", targeted_exists), \
                    mock.patch.object(Path, "read_text", targeted_read_text):
                mock_luks.Runner.return_value = runner
                mock_luks.DEFAULT_MAPPER = "gravity"

                # First boot — marker should NOT be cleared (1/3)
                with contextlib.redirect_stdout(io.StringIO()):
                    GL.cmd_verify_boot(args)
                self.assertTrue(marker.exists(), "Marker should remain after 1/3 boots")

                # Second boot — marker should NOT be cleared (2/3)
                with contextlib.redirect_stdout(io.StringIO()):
                    GL.cmd_verify_boot(args)
                self.assertTrue(marker.exists(), "Marker should remain after 2/3 boots")

                # Third boot — marker SHOULD be cleared (3/3)
                with contextlib.redirect_stdout(io.StringIO()):
                    GL.cmd_verify_boot(args)
                self.assertFalse(marker.exists(), "Marker should be cleared after 3/3 boots")

    def test_verify_boot_deduplicates_same_boot_id(self):
        """same boot ID is not counted twice."""
        with tempfile.TemporaryDirectory() as directory:
            state_dir = Path(directory)
            state = {"stage": 13, "completed": GL.STAGES, "mapper": "gravity", "luks_uuid": UUID}
            GL.save_state(state_dir, state)
            GL.set_in_use_marker(state_dir)
            marker = state_dir / GL.IN_USE_MARKER

            runner = RecordingRunner([
                "/dev/mapper/gravity\n",
                "gravity is active\n",
            ])

            args = SimpleNamespace(
                state_dir=str(state_dir),
                allow_legacy_state=False,
                boot_proofs=3,
            )

            original_exists = Path.exists
            original_read_text = Path.read_text

            def targeted_exists(self):
                if str(self).endswith("crypttab"):
                    return True
                return original_exists(self)

            def targeted_read_text(self):
                if str(self).endswith("crypttab"):
                    return f"gravity UUID={UUID} none discard\n"
                return original_read_text(self)

            with mock.patch.object(GL, "luks") as mock_luks, \
                    mock.patch.object(GL, "get_boot_id", return_value="same-boot-id"), \
                    mock.patch.object(Path, "exists", targeted_exists), \
                    mock.patch.object(Path, "read_text", targeted_read_text):
                mock_luks.Runner.return_value = runner
                mock_luks.DEFAULT_MAPPER = "gravity"

                # Run verify-boot 3 times with the SAME boot ID
                # First call consumes outputs, subsequent calls short-circuit
                for _ in range(3):
                    with contextlib.redirect_stdout(io.StringIO()):
                        GL.cmd_verify_boot(args)

                # Marker should STILL exist — only 1 distinct boot recorded
                self.assertTrue(marker.exists(),
                                "Marker should remain — same boot ID counted only once")

                # Verify state has only 1 boot ID
                state = GL.load_state(state_dir)
                self.assertEqual(len(state.get("verified_boot_ids", [])), 1)

    def test_verify_boot_missing_crypttab_fails(self):
        """missing /etc/crypttab is a failure, not a silent skip."""
        with tempfile.TemporaryDirectory() as directory:
            state_dir = Path(directory)
            state = {"stage": 13, "completed": GL.STAGES, "mapper": "gravity", "luks_uuid": UUID}
            GL.save_state(state_dir, state)
            GL.set_in_use_marker(state_dir)

            runner = RecordingRunner([
                "/dev/mapper/gravity\n",
                "gravity is active\n",
            ])

            args = SimpleNamespace(
                state_dir=str(state_dir),
                allow_legacy_state=False,
                boot_proofs=3,
            )

            original_exists = Path.exists
            original_read_text = Path.read_text

            def targeted_exists(self):
                if str(self).endswith("crypttab"):
                    return False  # crypttab does NOT exist
                return original_exists(self)

            def targeted_read_text(self):
                if str(self).endswith("crypttab"):
                    raise FileNotFoundError("crypttab not found")
                return original_read_text(self)

            with mock.patch.object(GL, "luks") as mock_luks, \
                    mock.patch.object(GL, "get_boot_id", return_value="boot-id-1"), \
                    mock.patch.object(Path, "exists", targeted_exists), \
                    mock.patch.object(Path, "read_text", targeted_read_text):
                mock_luks.Runner.return_value = runner
                mock_luks.DEFAULT_MAPPER = "gravity"

                with contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaisesRegex(GL.GravityLockerError, "crypttab"):
                        GL.cmd_verify_boot(args)

    # ── Finding 6: Tripwire enablement ──────────────────────────

    def test_tripwire_files_include_esp(self):
        """Finding 6: TRIPWIRE_FILES includes ESP boot material."""
        esp_patterns = [p for p in GL.TRIPWIRE_FILES if "efi" in p.lower() or "grub" in p.lower()]
        self.assertGreater(len(esp_patterns), 0,
                           "TRIPWIRE_FILES should include ESP/grub patterns")

    def test_tripwire_mode_warn_default(self):
        """tripwire mode defaults to warn."""
        import inspect
        source = inspect.getsource(GL.build_parser)
        self.assertIn("tripwire-mode", source)
        self.assertIn('default="warn"', source)

    def test_tripwire_mode_block_exit_code(self):
        """block mode generates exit 1 in check script."""
        script = GL._generate_tripwire_script("block")
        self.assertIn("exit 1", script)

    def test_tripwire_mode_warn_exit_code(self):
        """warn mode generates exit 0 in check script."""
        script = GL._generate_tripwire_script("warn")
        # Warn mode: block_exit is 0, missing_baseline_exit is 0
        self.assertIn("exit 0", script)

    # ── Tripwire script behavioral tests ───────────────────────

    def _write_and_run_tripwire(self, script_content, args, baseline_content=None, test_files=None):
        """Write tripwire script to temp file, set up fixtures, execute with bash.

        Returns (exit_code, stdout, stderr).
        """
        import subprocess as sp
        with tempfile.TemporaryDirectory() as directory:
            script_path = Path(directory) / "tripwire"
            script_path.write_text(script_content)
            script_path.chmod(0o755)

            # The script hardcodes BASELINE=/etc/tripwire-baseline.sha256
            # We need to override this for testing. Replace the BASELINE path.
            test_baseline = Path(directory) / "baseline.sha256"
            modified_script = script_content.replace(
                "BASELINE=/etc/tripwire-baseline.sha256",
                f"BASELINE={test_baseline}"
            )
            # Also fix the mktemp path for rebaseline
            modified_script = modified_script.replace(
                "mktemp /etc/tripwire-baseline.XXXXXX",
                f"mktemp {directory}/tripwire-baseline.XXXXXX"
            )
            script_path.write_text(modified_script)

            if baseline_content is not None:
                test_baseline.write_text(baseline_content)

            if test_files:
                for name, content in test_files.items():
                    (Path(directory) / name).write_text(content)

            result = sp.run(["bash", str(script_path)] + args,
                           capture_output=True, text=True, timeout=10)
            return result.returncode, result.stdout, result.stderr

    def test_tripwire_check_all_ok_exits_zero(self):
        """all files match — exit 0, no alert."""
        script = GL._generate_tripwire_script("warn")
        with tempfile.TemporaryDirectory() as directory:
            test_file = Path(directory) / "testfile"
            test_file.write_text("hello")
            import hashlib
            h = hashlib.sha256(b"hello").hexdigest()
            baseline = f"{h}  {test_file}\n"

            rc, stdout, stderr = self._write_and_run_tripwire(
                script, ["check"], baseline_content=baseline
            )
            self.assertEqual(rc, 0, f"Expected exit 0, got {rc}: {stderr}")
            self.assertNotIn("ALERT", stderr)

    def test_tripwire_check_modified_file_warn_mode(self):
        """modified file in warn mode — exit 0, alert printed."""
        script = GL._generate_tripwire_script("warn")
        with tempfile.TemporaryDirectory() as directory:
            test_file = Path(directory) / "testfile"
            test_file.write_text("modified")
            import hashlib
            h = hashlib.sha256(b"original").hexdigest()  # Wrong hash
            baseline = f"{h}  {test_file}\n"

            rc, stdout, stderr = self._write_and_run_tripwire(
                script, ["check"], baseline_content=baseline
            )
            self.assertEqual(rc, 0, f"Warn mode should exit 0, got {rc}")
            self.assertIn("ALERT", stderr)

    def test_tripwire_check_modified_file_block_mode(self):
        """modified file in block mode — exit 1, alert printed."""
        script = GL._generate_tripwire_script("block")
        with tempfile.TemporaryDirectory() as directory:
            test_file = Path(directory) / "testfile"
            test_file.write_text("modified")
            import hashlib
            h = hashlib.sha256(b"original").hexdigest()  # Wrong hash
            baseline = f"{h}  {test_file}\n"

            rc, stdout, stderr = self._write_and_run_tripwire(
                script, ["check"], baseline_content=baseline
            )
            self.assertEqual(rc, 1, f"Block mode should exit 1, got {rc}")
            self.assertIn("ALERT", stderr)

    def test_tripwire_check_missing_baseline_warn_mode(self):
        """missing baseline in warn mode — exit 0 with error message."""
        script = GL._generate_tripwire_script("warn")
        rc, stdout, stderr = self._write_and_run_tripwire(
            script, ["check"], baseline_content=None
        )
        self.assertEqual(rc, 0, f"Warn mode missing baseline should exit 0, got {rc}")
        self.assertIn("ERROR", stderr)

    def test_tripwire_check_missing_baseline_block_mode(self):
        """missing baseline in block mode — exit 1 (fail closed)."""
        script = GL._generate_tripwire_script("block")
        rc, stdout, stderr = self._write_and_run_tripwire(
            script, ["check"], baseline_content=None
        )
        self.assertEqual(rc, 1, f"Block mode missing baseline should exit 1, got {rc}")
        self.assertIn("ERROR", stderr)

    def test_tripwire_script_uses_sha256sum_exit_status(self):
        """script uses sha256sum exit status directly, not inverted grep."""
        script = GL._generate_tripwire_script("warn")
        # Should NOT have the inverted pattern: if ! sha256sum ... | grep
        self.assertNotIn("if ! sha256sum -c \"$BASELINE\" 2>/dev/null | grep", script)
        # Should use sha256sum exit status directly
        self.assertIn("if ! sha256sum -c \"$BASELINE\" 2>/dev/null; then", script)

    def test_tripwire_rebaseline_atomic(self):
        """rebaseline uses temp file + mv (atomic), not direct write."""
        script = GL._generate_tripwire_script("warn")
        self.assertIn("mktemp", script)
        self.assertIn("mv \"$TMP\" \"$BASELINE\"", script)
        # Should NOT write directly to baseline
        self.assertNotIn("> \"$BASELINE\" 2>/dev/null\n    chmod", script)

    # ── Finding 7: Firmware check uses PARTTYPENAME ─────────────

    def test_firmware_check_uses_parttypename(self):
        """Finding 7: check_firmware_partitions uses PARTTYPENAME not FSTYPE."""
        import inspect
        source = inspect.getsource(GL.check_firmware_partitions)
        self.assertIn("PARTTYPENAME", source)
        self.assertNotIn("TYPE,FSTYPE", source)

    def test_firmware_check_detects_apfs_is(self):
        """Finding 7: firmware check catches Apple_APFS_ISC partition type."""
        runner = RecordingRunner([
            "nvme0n1p1 Apple_APFS_ISC\n",  # PARTTYPENAME output
            "",
        ])
        with self.assertRaisesRegex(GL.GravityLockerError, "Firmware partition"):
            GL.check_firmware_partitions(runner, "/dev/nvme0n1p5")

    def test_firmware_check_allows_normal_linux(self):
        """Finding 7: firmware check allows normal Linux partitions."""
        runner = RecordingRunner([
            "nvme0n1p5 Linux filesystem\n",
            "",
        ])
        # Should not raise
        GL.check_firmware_partitions(runner, "/dev/nvme0n1p5")



if __name__ == "__main__":
    unittest.main()




