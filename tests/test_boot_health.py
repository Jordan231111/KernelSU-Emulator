import os
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from src.ksu_emulator.common import Error, ROOT
from src.ksu_emulator.hardening import wait_hardening
from src.ksu_emulator.susfs import install_susfs, specification, verify_susfs


class BootHealthTests(unittest.TestCase):
    def test_susfs_fallback_overrides_a_ready_property(self):
        mumu = Mock()
        adb = mumu.connect.return_value
        adb.shell.side_effect = ["1", "previous-boot"]
        result = verify_susfs(mumu, 0)
        self.assertFalse(result["verified"])
        self.assertFalse(result["behavior_tested"])
        self.assertEqual(result["fallback"], "previous-boot")
        adb.su.assert_not_called()

    def test_susfs_can_report_a_live_engine_before_configuration_finishes(self):
        mumu = Mock()
        adb = mumu.connect.return_value
        adb.shell.side_effect = ["0", ""]
        adb.su.side_effect = ["v2.3.0", "NON-GKI", "feature", "counter=3"]
        result = verify_susfs(mumu, 0)
        self.assertEqual(result["path_counters"], "counter=3")
        self.assertEqual(result["version"], "v2.3.0")
        self.assertFalse(result["verified"])

    def test_susfs_install_reports_failure_without_disabling_the_module(self):
        mumu = Mock()
        adb = mumu.connect.return_value
        profile, spec = specification()
        spec = {**spec, "status": "verified"}
        archive_hash = "a" * 64
        manifest = {"profile": profile, "specification": spec, "archive": "susfs.zip",
                    "archive_sha256": archive_hash, "files": {}}
        adb.shell.side_effect = ["0", "", "passed", archive_hash, ""]
        adb.su.return_value = ""
        with patch("src.ksu_emulator.susfs.validate_susfs", return_value=manifest), \
             patch("src.ksu_emulator.install.verify", return_value={"persistent_install_ready": True}), \
             patch("src.ksu_emulator.susfs.verify_susfs", return_value={"verified": False}), \
             patch("builtins.print"):
            with self.assertRaisesRegex(Error, "SUSFS startup did not complete"):
                install_susfs(mumu, 0, ROOT)
        mumu.stop.assert_called_once_with(0)
        mumu.start.assert_called_once_with(0)
        self.assertTrue(any("module install " in call.args[0] for call in adb.su.call_args_list))
        self.assertFalse(any("/disable" in call.args[0] and "rm " in call.args[0]
                             for call in adb.su.call_args_list))

    def test_susfs_update_preserves_disabled_marker_without_claiming_runtime_success(self):
        mumu = Mock()
        adb = mumu.connect.return_value
        profile, spec = specification()
        spec = {**spec, "status": "verified"}
        digest = "a" * 64
        manifest = {"profile": profile, "specification": spec, "archive": "susfs.zip",
                    "archive_sha256": digest, "files": {}}
        adb.shell.side_effect = ["0", "", "passed", digest, "", "0"]
        adb.su.side_effect = lambda command, **kwargs: "disabled" if (
            command.startswith("if [ -f ") or command.startswith("test -f ")) else ""
        with patch("src.ksu_emulator.susfs.validate_susfs", return_value=manifest), \
             patch("src.ksu_emulator.install.verify", return_value={"persistent_install_ready": True}), \
             patch("src.ksu_emulator.susfs.verify_susfs") as verify_engine, patch("builtins.print"):
            result = install_susfs(mumu, 0, ROOT)
        self.assertTrue(result["installed"])
        self.assertFalse(result["enabled"])
        self.assertFalse(result["behavior_tested"])
        self.assertTrue(any("touch /data/adb/modules_update/" in call.args[0] for call in adb.su.call_args_list))
        self.assertFalse(any("rm -f /data/adb/modules/" in call.args[0] for call in adb.su.call_args_list))
        verify_engine.assert_not_called()

    def test_susfs_reinstall_consumes_disabled_preference_after_full_removal(self):
        mumu = Mock()
        adb = mumu.connect.return_value
        profile, spec = specification()
        spec = {**spec, "status": "verified"}
        digest = "a" * 64
        manifest = {"profile": profile, "specification": spec, "archive": "susfs.zip",
                    "archive_sha256": digest, "files": {}}
        adb.shell.side_effect = ["0", "", "passed", digest, "", "0"]
        def read(command, **kwargs):
            if command.startswith("cat /data/adb/ksu/.mumu-restoration"):
                return json.dumps({"schema": 1, "profile": profile["id"], "susfs_disabled": True})
            if command.startswith("test -f "):
                return "disabled"
            return ""
        adb.su.side_effect = read
        with patch("src.ksu_emulator.susfs.validate_susfs", return_value=manifest), \
             patch("src.ksu_emulator.install.verify", return_value={"persistent_install_ready": True}), \
             patch("src.ksu_emulator.susfs.verify_susfs") as verify_engine, patch("builtins.print"):
            result = install_susfs(mumu, 3, ROOT)
        self.assertFalse(result["enabled"])
        self.assertFalse(result["behavior_tested"])
        verify_engine.assert_not_called()
        self.assertTrue(any(call.args[0] == "rm /data/adb/ksu/.mumu-restoration.json" for call in adb.su.call_args_list))

    def test_present_module_enablement_takes_priority_over_old_removal_receipt(self):
        mumu = Mock()
        adb = mumu.connect.return_value
        profile, spec = specification()
        spec = {**spec, "status": "verified"}
        digest = "b" * 64
        manifest = {"profile": profile, "specification": spec, "archive": "susfs.zip",
                    "archive_sha256": digest, "files": {}}
        adb.shell.side_effect = ["0", "", "passed", digest, ""]
        adb.su.side_effect = lambda command, **kwargs: "present" if command.startswith("if [ -d ") else ""
        with patch("src.ksu_emulator.susfs.validate_susfs", return_value=manifest), \
             patch("src.ksu_emulator.install.verify", return_value={"persistent_install_ready": True}), \
             patch("src.ksu_emulator.susfs.verify_susfs", return_value={"verified": True}), patch("builtins.print"):
            self.assertTrue(install_susfs(mumu, 3, ROOT)["verified"])
        self.assertFalse(any(".mumu-restoration.json" in call.args[0] or "touch " in call.args[0] for call in adb.su.call_args_list))

    def test_boot_completed_does_not_bypass_service_stability(self):
        booting = {"verified": False, "fallback": None}
        healthy = {"verified": True, "fallback": None}
        with patch("src.ksu_emulator.hardening.verify_hardening", side_effect=[booting, booting, healthy]) as check, \
             patch("src.ksu_emulator.hardening.time.sleep"):
            self.assertEqual(wait_hardening(Mock(), 0, "profile"), healthy)
            self.assertEqual(check.call_count, 3)

    def test_permissive_fallback_is_returned_as_failure(self):
        failed = {"verified": False, "fallback": "timeout"}
        with patch("src.ksu_emulator.hardening.verify_hardening", return_value=failed) as check:
            self.assertEqual(wait_hardening(Mock(), 0, "profile"), failed)
            check.assert_called_once()

    def test_health_failure_is_returned_without_waiting_for_host_timeout(self):
        failed = {"verified": False, "fallback": None, "boot_health": "failed"}
        with patch("src.ksu_emulator.hardening.verify_hardening", return_value=failed) as check:
            self.assertEqual(wait_hardening(Mock(), 0, "profile"), failed)
            check.assert_called_once()


@unittest.skipIf(os.name == "nt" or not shutil.which("sh"), "Requires a POSIX shell")
class EnforcementScriptTests(unittest.TestCase):
    """Execute the production scripts with isolated files and simulated Android commands."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="ksu-enforcement-test-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.base = self.root / "state"
        self.props = self.root / "properties"
        self.bin = self.root / "bin"
        for path in (self.base, self.props, self.bin):
            path.mkdir()
        (self.root / "boot-id").write_text("current-boot")
        self.mode = self.root / "enforce"
        self.mode.write_text("0")
        self.env = {**os.environ, "PATH": str(self.bin) + os.pathsep + os.defpath,
                    "TEST_ROOT": str(self.root), "TEST_BASE": str(self.base), "TEST_BIN": str(self.bin),
                    "TEST_PROPS": str(self.props), "TEST_UNHEALTHY": "", "TEST_RECOVER_AFTER": "999",
                    "TEST_READBACK": "1"}
        stubs = {
            "ksud": "exit 0\n",
            "sync": "exit 0\n",
            "cat": '''if [ "$1" = "$TEST_ROOT/enforce" ] && [ "$TEST_READBACK" = 0 ]; then
    printf 0
else
    exec /bin/cat "$@"
fi
''',
            "setprop": 'printf "%s" "${2-}" >"$TEST_PROPS/$1"\n',
            "getprop": '''polls=0
[ ! -f "$TEST_ROOT/polls" ] || read -r polls <"$TEST_ROOT/polls" || :
if [ "$1" = "init.svc.$TEST_UNHEALTHY" ] && [ "$polls" -lt "$TEST_RECOVER_AFTER" ]; then
    printf stopped
else
    printf running
fi
''',
            "sleep": '''polls=0
[ ! -f "$TEST_ROOT/polls" ] || read -r polls <"$TEST_ROOT/polls" || :
printf '%s' "$((polls+1))" >"$TEST_ROOT/polls"
''',
        }
        for name, text in stubs.items():
            path = self.bin / name
            path.write_text("#!/bin/sh\nset -eu\n" + text)
            path.chmod(0o755)

    def run_script(self, name):
        script = self.root / name
        text = (ROOT / "profiles/mumu-pro-1.9.2-arm64/hardening" / name).read_text()
        for original, replacement in (
                ("/data/adb/ksu-emulator", "$TEST_BASE"),
                ("/data/adb/ksud", '"$TEST_BIN/ksud"'),
                ("/proc/sys/kernel/random/boot_id", '"$TEST_ROOT/boot-id"'),
                ("/sys/fs/selinux/enforce", '"$TEST_ROOT/enforce"')):
            text = text.replace(original, replacement)
        script.write_text(text)
        return subprocess.run(["sh", str(script)], env=self.env, capture_output=True, text=True, timeout=30)

    def prop(self, name):
        return (self.props / ("sys.ksu_mumu_policy." + name)).read_text()

    def enable(self):
        result = self.run_script("guard.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.mode.read_text(), "1")
        self.assertEqual(self.prop("enforcing_ready"), "1")

    def test_missing_checkpoint_neither_delays_nor_relaxes_enforcement(self):
        self.enable()
        self.assertEqual(self.prop("boot_health"), "pending")
        self.assertFalse((self.root / "polls").exists())
        self.assertFalse((self.base / "enforcing-pending").exists())

    def test_stale_pending_and_completed_boot_cannot_block_enforcement(self):
        (self.base / "enforcing-pending").write_text("old-boot")
        (self.base / "enforcing-boot-ok").write_text("old-boot")
        (self.props / "sys.ksu_mumu_policy.fallback").write_text("previous-boot")
        self.enable()
        self.assertFalse((self.base / "enforcing-pending").exists())
        self.assertEqual(self.prop("fallback"), "")

    def test_interrupted_boot_does_not_disable_next_boot(self):
        self.enable()  # No health checkpoint before the simulated next boot.
        (self.root / "boot-id").write_text("next-boot")
        self.mode.write_text("0")
        self.enable()
        result = self.run_script("mark-boot.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.base / "enforcing-boot-ok").read_text(), "next-boot")

    def test_health_success_publishes_current_boot_atomically(self):
        self.enable()
        (self.base / "enforcing-boot-ok").write_text("old-boot")
        result = self.run_script("mark-boot.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.prop("boot_health"), "passed")
        self.assertEqual((self.base / "enforcing-boot-ok").read_text(), "current-boot")
        self.assertFalse((self.base / "enforcing-boot-ok.new").exists())

    def test_service_timeout_reports_failure_and_leaves_enforcement_enabled(self):
        self.enable()
        self.env["TEST_UNHEALTHY"] = "media.swcodec"
        result = self.run_script("mark-boot.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.prop("boot_health"), "failed")
        self.assertEqual(self.mode.read_text(), "1")
        self.assertEqual(self.prop("enforcing_ready"), "1")
        self.assertFalse((self.base / "enforcing-boot-ok").exists())
        log = (self.base / "policy.log").read_text()
        self.assertIn("media.swcodec=stopped", log)
        self.assertIn("boot=current-boot", log)

    def test_service_recovery_can_succeed_on_last_health_check(self):
        self.enable()
        self.env.update(TEST_UNHEALTHY="media.swcodec", TEST_RECOVER_AFTER="50")
        result = self.run_script("mark-boot.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.prop("boot_health"), "passed")
        self.assertEqual(self.mode.read_text(), "1")
        self.assertEqual((self.root / "polls").read_text(), "59")

    def test_failed_enforcement_readback_cannot_report_ready(self):
        self.env["TEST_READBACK"] = "0"
        result = self.run_script("guard.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.prop("enforcing_ready"), "0")
        self.assertEqual(self.prop("boot_health"), "failed")

    def test_logging_failure_does_not_prevent_enforcement(self):
        (self.base / "policy.log").mkdir()  # Opening the diagnostic log must fail.
        result = self.run_script("guard.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.mode.read_text(), "1")
        self.assertEqual(self.prop("enforcing_ready"), "0")
        self.assertEqual(self.prop("boot_health"), "failed")

    def test_health_logging_failure_reports_unhealthy_without_relaxing_mode(self):
        self.enable()
        (self.base / "policy.log").unlink()
        (self.base / "policy.log").mkdir()
        result = self.run_script("mark-boot.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.mode.read_text(), "1")
        self.assertEqual(self.prop("boot_health"), "failed")

    def test_health_check_rejects_actual_permissive_mode(self):
        self.enable()
        self.mode.write_text("0")  # Simulate an independent privileged writer.
        result = self.run_script("mark-boot.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.prop("boot_health"), "failed")
        self.assertFalse((self.base / "enforcing-boot-ok").exists())
