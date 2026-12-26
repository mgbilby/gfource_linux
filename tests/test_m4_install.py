import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
M4_INSTALL = ROOT / "tools/m4-install"


def write_executable(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    path.chmod(0o755)


def write_with_sidecar(path, content):
    path.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    path.with_name(path.name + ".sha256").write_text(f"{digest}  {path.name}\n")


class ScriptContractTests(unittest.TestCase):
    def test_build_script_fail_closed_contracts(self):
        script = (M4_INSTALL / "build-in-vm.sh").read_text()
        for command in (
            "cryptsetup", "python3", "losetup", "dd", "chroot", "findmnt",
            "lsblk", "blockdev", "wipefs", "sha256sum", "mount", "umount",
            "rsync", "btrfs", "mkfs.btrfs", "dracut", "depmod", "shred",
        ):
            self.assertIn(command, script)
        for filename in (
            "rootfs-luks.img.sha256", "rootfs-luks.json.sha256",
            "boot-luks.img.sha256", "recovery-key.txt", "recovery-README.txt",
            "luks-header-backup.img",
        ):
            self.assertIn(filename, script)
        self.assertIn("trap cleanup EXIT", script)
        self.assertIn('if [ "$CREATED_KEY" = "1" ]', script)
        self.assertIn('shred -u "$KEY_FILE"', script)
        self.assertIn("BOOT_IMG set but not found", script)
        self.assertIn('[ -e "$KEY_FILE" ] || [ -L "$KEY_FILE" ]', script)

    def test_orchestrator_selective_copy_and_write_gates(self):
        script = (M4_INSTALL / "orchestrate.sh").read_text()
        self.assertIn('OUT_DIR=${OUT_DIR:-$HOME/gfource-out}', script)
        self.assertNotIn("scpx -r", script)
        self.assertNotIn("scp -r", script)
        self.assertIn('scpx "$TOOL_DIR/src/luks.py"', script)
        self.assertIn('scpx "$TOOL_DIR/tools/gravity-installer-luks.py"', script)
        self.assertIn('scpx "$HERE/build-in-vm.sh"', script)
        self.assertIn("copy_from_guest boot-luks.img boot-luks.img.sha256", script)
        self.assertIn("BOOT_DISK_ID set but boot-luks.img is missing", script)
        self.assertIn("READBACK must be YES or no", script)
        self.assertIn('if [ "${READBACK:-YES}" = "YES" ]', script)
        self.assertIn('verify_readback "$OUT_DIR/rootfs-luks.img"', script)

    def test_preflight_and_registration_fail_closed_contracts(self):
        preflight = (M4_INSTALL / "preflight.sh").read_text()
        self.assertIn("FileVault must be On and its status must be readable", preflight)
        self.assertIn("Running = 1", preflight)
        self.assertIn("Running = 0", preflight)
        self.assertIn("unrecognized Time Machine status", preflight)
        self.assertIn("aarch64|arm64", preflight)
        self.assertIn("BOOT_IMG set but not found", preflight)
        registration = (M4_INSTALL / "register-1tr.sh.template").read_text()
        self.assertIn("not paired", registration)
        self.assertIn("could not confirm paired state", registration)
        self.assertIn('read -rp "type YES to perform registration: "', registration)
        self.assertIn('read -rp "type the volume group id ($VGID) to confirm: "', registration)
        self.assertIn("MODE must be macho or raw", registration)
        self.assertNotIn("CONFIRM", registration)

    def test_playbook_series_and_site_wording_are_consistent(self):
        expected_headings = {
            "10-encrypted-dual-boot-in-memory.md": "# Playbook 10 — Dual-boot in-memory:",
            "20-encrypted-single-boot-in-memory.md": "# Playbook 20 — Single-boot in-memory:",
            "30-encrypted-post-install.md": "# Playbook 30 — Post-install encryption",
            "40-recovery.md": "# Playbook 40 —",
            "100-optimize-ml-llm.md": "# Playbook 100 —",
        }
        self.assertEqual(
            {path.name for path in (ROOT / "playbooks").glob("*.md")},
            set(expected_headings),
        )
        readme = (ROOT / "README.md").read_text()
        index = (ROOT / "docs/index.md").read_text()
        for filename, heading in expected_headings.items():
            with self.subTest(filename=filename):
                playbook = (ROOT / "playbooks" / filename).read_text()
                self.assertTrue(playbook.startswith(heading))
                self.assertIn(f"playbooks/{filename}", readme)
                self.assertIn(f"playbooks/{filename}", index)

        opening = (
            "LUKS2 encryption of dual-boot and single-boot Gravity Linux installation, "
            "DFU recovery of MacOS from a connected Mac running Linux, and ML/LLM "
            "optimizations."
        )
        for text in (readme, index):
            normalized = " ".join(text.split())
            self.assertIn(opening, normalized)
            self.assertIn("Independent community project", text)
            self.assertIn("Not affiliated with or endorsed by", text)
        self.assertIn("**GravityInstaller-LUKS**", index)
        layout = (ROOT / "docs/_layouts/default.html").read_text()
        self.assertIn('{% if page.title != "Home" %}', layout)

    def test_install_time_playbooks_compare_swift_and_python_frontends(self):
        for filename in (
            "10-encrypted-dual-boot-in-memory.md",
            "20-encrypted-single-boot-in-memory.md",
        ):
            with self.subTest(filename=filename):
                playbook = (ROOT / "playbooks" / filename).read_text()
                self.assertIn("Swift", playbook)
                self.assertIn("Python", playbook)
                self.assertIn("recoveryOS", playbook)
                self.assertIn("cryptsetup", playbook)
                self.assertIn("unvalidated", playbook.lower())
                self.assertNotIn("curl -fsSL", playbook)

    def test_active_guides_avoid_retrospective_status_labels(self):
        paths = [ROOT / "README.md"]
        for directory in ("docs", "playbooks"):
            paths.extend((ROOT / directory).rglob("*.md"))
        for path in paths:
            with self.subTest(path=path.relative_to(ROOT)):
                text = path.read_text().lower()
                for label in (
                    "legacy", "reopened", "historical", "archived",
                    "predates", "retired", "obsolete",
                ):
                    self.assertNotIn(label, text)

    def test_automation_status_covers_each_playbook(self):
        status = (ROOT / "docs/automation-status.md").read_text()
        self.assertIn("Scriptable in principle", status)
        self.assertIn("Current implementation", status)
        self.assertIn("Automation work remaining", status)
        self.assertIn("not measured code coverage", status)
        self.assertIn("No playbook has an approved end-to-end automated run", status)
        for number in ("10", "20", "30", "40", "100"):
            with self.subTest(playbook=number):
                self.assertIn(f"**{number} —", status)

    def test_active_playbooks_exclude_image_production_workflow(self):
        for path in (ROOT / "playbooks").glob("*.md"):
            with self.subTest(path=path.name):
                playbook = path.read_text().lower()
                self.assertNotIn("create-image", playbook)
                self.assertNotIn("rootfs-luks.img", playbook)
                self.assertNotIn("prebuilt", playbook)

    def test_recovery_wording_uses_macos_availability_scope(self):
        paths = [ROOT / "README.md", ROOT / "CREDITS.md"]
        for directory in ("docs", "playbooks", "archive", "pr"):
            paths.extend((ROOT / directory).rglob("*.md"))
        for path in paths:
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertNotIn("brick" "ed", path.read_text().lower())
        for path in (
            ROOT / "README.md",
            ROOT / "docs/index.md",
            ROOT / "playbooks/40-recovery.md",
        ):
            self.assertIn("no longer installed or bootable", path.read_text())

    def test_all_markdown_playbook_references_resolve(self):
        pattern = re.compile(r"playbooks/[A-Za-z0-9._-]+\.md")
        for path in ROOT.rglob("*.md"):
            if ".git" in path.parts:
                continue
            for target in pattern.findall(path.read_text(encoding="utf-8")):
                with self.subTest(source=path.relative_to(ROOT), target=target):
                    self.assertTrue((ROOT / target).is_file())

    def test_install_time_in_memory_playbooks_require_luks_before_root_copy(self):
        for filename in (
            "10-encrypted-dual-boot-in-memory.md",
            "20-encrypted-single-boot-in-memory.md",
        ):
            with self.subTest(filename=filename):
                playbook = (ROOT / "playbooks" / filename).read_text()
                self.assertIn("already-bootable RAM Linux", playbook)
                self.assertIn("No validated", playbook)
                self.assertIn("before the root copy", playbook)
                self.assertIn("several **distinct** reboots", " ".join(playbook.split()))
                self.assertIn("playbooks/40-recovery.md", playbook)
                self.assertNotIn("gravity-locker.py run", playbook)
                self.assertNotIn("verify-boot", playbook)

    def test_post_install_playbook_uses_state_based_staged_verification(self):
        playbook = (ROOT / "playbooks/30-encrypted-post-install.md").read_text()
        self.assertIn("AsahiLocker-style post-install", playbook)
        self.assertIn("--stage", playbook)
        self.assertIn("verify-boot", playbook)
        self.assertIn("several **distinct** reboots", playbook)
        self.assertIn("playbooks/40-recovery.md", playbook)
        self.assertNotIn("gravity-installer-luks.py verify", playbook)


class OrchestratorBehaviorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.repo = self.base / "repo"
        self.script_dir = self.repo / "tools/m4-install"
        self.script_dir.mkdir(parents=True)
        self.script = self.script_dir / "orchestrate.sh"
        shutil.copy2(M4_INSTALL / "orchestrate.sh", self.script)
        self.out = self.base / "out"
        self.fake_bin = self.base / "bin"
        self.fake_bin.mkdir()
        self.log = self.base / "commands.log"
        write_executable(
            self.fake_bin / "diskutil",
            '#!/bin/sh\nprintf "diskutil %s\\n" "$*" >> "$COMMAND_LOG"\n'
            'if [ "${1:-}" = "list" ]; then printf "fake disk list\\n"; fi\n',
        )
        for name in ("dd", "sudo"):
            write_executable(
                self.fake_bin / name,
                f'#!/bin/sh\nprintf "{name} %s\\n" "$*" >> "$COMMAND_LOG"\n',
            )
        write_executable(
            self.fake_bin / "shasum",
            '#!/usr/bin/env python3\n'
            'import hashlib, os, pathlib, sys\n'
            'if sys.argv[1:4] != ["-a", "256", "-c"]:\n'
            '    raise SystemExit(2)\n'
            'sidecar = pathlib.Path(sys.argv[4])\n'
            'for line in sidecar.read_text().splitlines():\n'
            '    expected, name = line.split(None, 1)\n'
            '    name = name.strip().lstrip("*")\n'
            '    actual = hashlib.sha256((sidecar.parent / name).read_bytes()).hexdigest()\n'
            '    if actual != expected:\n'
            '        print(f"{name}: FAILED")\n'
            '        raise SystemExit(1)\n'
            '    print(f"{name}: OK")\n',
        )

    def tearDown(self):
        self.temporary.cleanup()

    def run_write(self, out=None, extra_env=None):
        env = os.environ.copy()
        for name in (
            "BOOT_DISK_ID", "BOOT_IMG", "EXECUTE_WRITE", "EXECUTE_PARTITION",
            "READBACK", "CREATE_KERNEL_CMDLINE",
        ):
            env.pop(name, None)
        env.update({
            "PATH": str(self.fake_bin) + os.pathsep + env["PATH"],
            "COMMAND_LOG": str(self.log),
            "OUT_DIR": str(out or self.out),
            "ROOT_DISK_ID": "diskTestRoot",
        })
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(self.script), "write"],
            cwd=self.base,
            env=env,
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )

    def command_names(self):
        if not self.log.exists():
            return []
        return [line.split(" ", 1)[0] for line in self.log.read_text().splitlines()]

    def write_root_outputs(self):
        self.out.mkdir()
        write_with_sidecar(self.out / "rootfs-luks.img", b"test root image")
        write_with_sidecar(self.out / "rootfs-luks.json", b"{}\n")

    def test_missing_sidecar_fails_before_disk_or_write_commands(self):
        self.out.mkdir()
        write_with_sidecar(self.out / "rootfs-luks.img", b"test root image")
        (self.out / "rootfs-luks.json").write_text("{}\n")
        result = self.run_write()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("rootfs-luks.json.sha256", result.stdout + result.stderr)
        self.assertEqual(self.command_names(), [])

    def test_valid_sidecars_remain_print_only_without_execute_gate(self):
        self.write_root_outputs()
        result = self.run_write()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("print-only", result.stdout)
        self.assertIn("diskutil", self.command_names())
        self.assertNotIn("dd", self.command_names())
        self.assertNotIn("sudo", self.command_names())

    def test_repo_local_output_is_rejected_and_not_created(self):
        out = self.repo / "generated-output"
        result = self.run_write(out=out)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("outside the repository tree", result.stdout + result.stderr)
        self.assertFalse(out.exists())
        self.assertEqual(self.command_names(), [])

    def test_expected_boot_image_cannot_be_silently_omitted(self):
        self.write_root_outputs()
        result = self.run_write(extra_env={"BOOT_DISK_ID": "diskTestBoot"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("BOOT_DISK_ID set but boot-luks.img is missing", result.stdout + result.stderr)
        self.assertEqual(self.command_names(), [])

    def test_separate_boot_image_uses_its_own_sidecar_and_stays_print_only(self):
        self.write_root_outputs()
        write_with_sidecar(self.out / "boot-luks.img", b"test boot image")
        result = self.run_write(extra_env={"BOOT_DISK_ID": "diskTestBoot"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("boot-luks.img: OK", result.stdout)
        self.assertIn("print-only", result.stdout)
        self.assertNotIn("dd", self.command_names())
        self.assertNotIn("sudo", self.command_names())


class BuildScriptBehaviorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.script_dir = self.base / "repo/tools/m4-install"
        self.script_dir.mkdir(parents=True)
        self.script = self.script_dir / "build-in-vm.sh"
        shutil.copy2(M4_INSTALL / "build-in-vm.sh", self.script)
        self.tool_dir = self.base / "tool"
        (self.tool_dir / "tools").mkdir(parents=True)
        (self.tool_dir / "src").mkdir()
        (self.tool_dir / "tools/gravity-installer-luks.py").write_text("")
        (self.tool_dir / "src/luks.py").write_text("")
        self.source = self.base / "source.img"
        self.source.write_bytes(b"disposable source")
        self.out = self.base / "out"
        self.fake_bin = self.base / "bin"
        self.fake_bin.mkdir()
        self.log = self.base / "commands.log"
        self.key_file = self.out / ".luks.key"
        for name in (
            "cryptsetup", "losetup", "dd", "chroot", "findmnt", "lsblk",
            "blockdev", "wipefs", "mount", "umount", "rsync", "btrfs",
            "mkfs.btrfs", "dracut", "depmod",
        ):
            write_executable(
                self.fake_bin / name,
                f'#!/bin/sh\nprintf "{name} %s\\n" "$*" >> "$COMMAND_LOG"\n',
            )
        write_executable(
            self.fake_bin / "uname",
            '#!/bin/sh\nprintf "aarch64\\n"\n',
        )
        write_executable(
            self.fake_bin / "sha256sum",
            '#!/bin/sh\nprintf "%064d  %s\\n" 0 "$1"\n',
        )
        write_executable(
            self.fake_bin / "shred",
            '#!/bin/sh\nprintf "shred %s\\n" "$*" >> "$COMMAND_LOG"\n'
            'if [ "${1:-}" = "-u" ]; then /bin/rm -f "$2"; fi\n',
        )
        write_executable(
            self.fake_bin / "python3",
            '#!/bin/bash\nprintf "python3 %s\\n" "$*" >> "$COMMAND_LOG"\n'
            'if [ "${FAKE_PYTHON_FAIL:-0}" = "1" ]; then exit 42; fi\n'
            'output=\nmanifest=\n'
            'while [ "$#" -gt 0 ]; do\n'
            '  case "$1" in\n'
            '    --output) output=$2; shift 2;;\n'
            '    --manifest) manifest=$2; shift 2;;\n'
            '    *) shift;;\n'
            '  esac\n'
            'done\n'
            'out_dir=$(dirname "$output")\n'
            'printf "encrypted test image" > "$output"\n'
            'printf "{}\\n" > "$manifest"\n'
            'printf "test recovery key" > "$out_dir/recovery-key.txt"\n'
            'printf "test recovery instructions" > "$out_dir/recovery-README.txt"\n'
            'printf "test header backup" > "$out_dir/luks-header-backup.img"\n',
        )

    def tearDown(self):
        self.temporary.cleanup()

    def run_build(self, extra_env=None):
        env = os.environ.copy()
        for name in ("KEY_FILE", "BOOT_IMG", "CREATE_KERNEL_CMDLINE", "FAKE_PYTHON_FAIL"):
            env.pop(name, None)
        env.update({
            "PATH": str(self.fake_bin) + os.pathsep + env["PATH"],
            "COMMAND_LOG": str(self.log),
            "TOOL_DIR": str(self.tool_dir),
            "SOURCE_IMG": str(self.source),
            "OUT_DIR": str(self.out),
        })
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(self.script)],
            cwd=self.base,
            env=env,
            input="test-passphrase\ntest-passphrase\n",
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )

    def test_self_created_key_is_removed_after_success(self):
        result = self.run_build()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.key_file.exists())
        self.assertIn("shred -u", self.log.read_text())
        for name in (
            "rootfs-luks.img", "rootfs-luks.json", "rootfs-luks.img.sha256",
            "rootfs-luks.json.sha256", "recovery-key.txt", "recovery-README.txt",
            "luks-header-backup.img",
        ):
            self.assertTrue((self.out / name).is_file(), name)

    def test_self_created_key_is_removed_after_failure(self):
        result = self.run_build(extra_env={"FAKE_PYTHON_FAIL": "1"})
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.key_file.exists())
        self.assertIn("shred -u", self.log.read_text())

    def test_stale_recovery_output_is_not_overwritten(self):
        self.out.mkdir()
        stale = self.out / "recovery-key.txt"
        stale.write_text("do not replace")
        result = self.run_build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to overwrite", result.stdout + result.stderr)
        self.assertEqual(stale.read_text(), "do not replace")
        self.assertNotIn("python3", self.log.read_text() if self.log.exists() else "")

    def test_explicit_missing_boot_image_fails_before_build(self):
        missing = self.base / "missing-boot.img"
        result = self.run_build(extra_env={"BOOT_IMG": str(missing)})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("BOOT_IMG set but not found", result.stdout + result.stderr)
        self.assertNotIn("python3", self.log.read_text() if self.log.exists() else "")


if __name__ == "__main__":
    unittest.main()
