import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from src.ksu_emulator.bundle import FILES, SYSTEM_FILES
from src.ksu_emulator.common import Error, load_profile, save_json, sha256
from src.ksu_emulator.install import boot_with_vendor_root, install, upgrade, verify
from src.ksu_emulator.maintenance import compare_capture, read_capture
from src.ksu_emulator.mumu import MuMu
from src.ksu_emulator.profiles import build_settings, validate_profile
from src.ksu_emulator.upstream import select_manager


class CompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.profile = load_profile()
        # These tests exercise installation phases after candidate approval.
        self.profile.setdefault("validation", {})["status"] = "verified"

    def test_app_only_update_is_candidate_for_reuse(self):
        result = compare_capture({"evidence": {**self.profile, "emulator_version": "2.0"}}, self.profile)
        self.assertEqual(result["classification"], "app-update-same-kernel")
        self.assertTrue(result["reuse_build_candidate"])

    def test_same_release_string_is_not_abi_proof(self):
        for key in ("kernel_image_sha256", "config_gz_sha256", "vendor_module_sha256", "kernel_version"):
            with self.subTest(key=key):
                result = compare_capture({"evidence": {**self.profile, key: "changed"}}, self.profile)
                self.assertFalse(result["reuse_build_candidate"])
                self.assertEqual(result["classification"], "kernel-port-required")

    def test_missing_driver_evidence_refuses_reuse(self):
        result = compare_capture({"evidence": {**self.profile, "vendor_module_sha256": None}}, self.profile)
        self.assertEqual(result["classification"], "insufficient-evidence")
        self.assertFalse(result["reuse_build_candidate"])

    def test_recipe_injection_and_malformed_fields_are_rejected(self):
        for key, value in (("ksu_tag", 'v3; touch /tmp/unwanted'), ("ksud_sha256", None),
                           ("ksu_package", []), ("ksu_version", True)):
            with self.subTest(key=key), self.assertRaises(Error):
                validate_profile({**self.profile, key: value})
        for key, value in (("module_directory", "../other"), ("kernel_config", "/etc/passwd"),
                           ("local_version", "$(command)"), ("uapi_version", True)):
            with self.subTest(key=key), self.assertRaises(Error):
                validate_profile({**self.profile, "build": {**build_settings(self.profile), key: value}})

    def test_new_profile_requires_explicit_schema_and_recipe(self):
        with self.assertRaises(Error):
            validate_profile({**self.profile, "id": "new-profile"})
        with self.assertRaises(Error):
            validate_profile({**{k: v for k, v in self.profile.items() if k != "build"}, "id": "new-profile", "schema": 2})

    def test_capture_detects_changed_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            for name in ("config.gz", "kernel.config"):
                (path / name).write_bytes(b"original")
            save_json(path / "report.json", {"schema": 1, "evidence": {},
                "files": {name: sha256(path / name) for name in ("config.gz", "kernel.config")}})
            read_capture(path)
            (path / "kernel.config").write_bytes(b"changed")
            with self.assertRaises(Error):
                read_capture(path)

    def test_candidate_install_is_blocked_before_instance_changes(self):
        manifest = {"profile": {**self.profile, "validation": {"status": "candidate"}}}
        mumu = Mock()
        with patch("src.ksu_emulator.install.validate_bundle", return_value=manifest), self.assertRaises(Error):
            install(mumu, 2, Path("unused"))
        self.assertFalse(mumu.mock_calls)

    def test_repeat_install_checks_every_file_before_changing_instance(self):
        mumu = Mock()
        mumu.info.return_value = {"state": "running"}
        mumu.settings.return_value = {"vmRootEnable": False, "systemFilePermissionType": 1}
        adb = mumu.start.return_value
        adb.shell.side_effect = lambda command, **kw: "package:/data/app/manager.apk" if command.startswith("pm path") else "1"
        paths = ["/system/etc/ksu-emulator/" + name for name in SYSTEM_FILES]
        paths.extend(["/system/etc/init/ksu-emulator.rc", "/data/app/manager.apk"])
        digest = "a" * 64
        adb.call.return_value.returncode = 0
        adb.call.return_value.stdout = "".join(f"{digest}  {p}\n" for p in paths).encode()
        manifest = {"profile": self.profile, "files": dict.fromkeys(FILES, digest)}
        evidence = {"persistent_install_ready": True, "privileged_verification_required": False, "adb_uid": "2000"}
        with patch("src.ksu_emulator.install.validate_bundle", return_value=manifest), \
             patch("src.ksu_emulator.install.verify", return_value=evidence) as check:
            result = install(mumu, 0, Path("unused"))
            self.assertTrue(result["already_installed"])
            check.assert_called_once()
            evidence["adb_uid"] = "0"
            with self.assertRaisesRegex(Error, "Ordinary ADB"):
                install(mumu, 0, Path("unused"))
            manifest["files"]["manager.apk"] = "b" * 64
            with self.assertRaisesRegex(Error, "manager.apk"):
                install(mumu, 0, Path("unused"))
        mumu.configure.assert_not_called()
        mumu.stop.assert_not_called()
        adb.push.assert_not_called()

    def test_vendor_root_waits_for_persisted_setting(self):
        mumu = Mock()
        mumu.settings.side_effect = [{"vmRootEnable": True}, {"vmRootEnable": False}]
        with patch("src.ksu_emulator.mumu.time.sleep") as wait:
            MuMu.configure(mumu, 2, vmRootEnable=False)
        wait.assert_called_once()

    def test_vendor_root_requires_a_new_boot_and_shell_uid(self):
        old = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        new = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
        mumu = Mock()
        mumu.start.return_value.shell.return_value = old + "\n2000"
        mumu.connect.return_value.shell.side_effect = [Error("offline"), new + "\n0", new + "\n2000"]
        mumu.settings.return_value = {"vmRootEnable": False}
        attempts = []
        with patch("src.ksu_emulator.install.time.sleep"):
            boot_with_vendor_root(mumu, 2, old, attempts, enabled=False)
        self.assertEqual(len(attempts), 1)
        self.assertEqual(attempts[0]["boot"], new)
        mumu.start.assert_called_once()

    def test_persistent_root_fails_after_one_cold_boot_retry(self):
        old = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        first = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
        second = "cccccccc-cccc-cccc-cccc-cccccccccccc"
        mumu = Mock()
        mumu.start.return_value.shell.side_effect = [first + "\n0", second + "\n0"]
        attempts = []
        with patch("src.ksu_emulator.install.time.monotonic", side_effect=[0, 20, 30, 50]), \
             self.assertRaisesRegex(Error, "adb_uid"):
            boot_with_vendor_root(mumu, 2, old, attempts, enabled=False)
        self.assertEqual([row["previous_boot"] for row in attempts], [old, first])
        self.assertEqual(mumu.configure.call_count, 2)

    def test_retry_accepts_shell_only_on_another_distinct_boot(self):
        old = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        first = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
        second = "cccccccc-cccc-cccc-cccc-cccccccccccc"
        mumu = Mock()
        mumu.start.return_value.shell.side_effect = [first + "\n0", second + "\n2000"]
        mumu.settings.return_value = {"vmRootEnable": False}
        attempts = []
        with patch("src.ksu_emulator.install.time.monotonic", side_effect=[0, 20, 30]):
            boot_with_vendor_root(mumu, 2, old, attempts, enabled=False)
        self.assertEqual([row["adb_uid"] for row in attempts], ["0", "2000"])
        self.assertEqual(attempts[1]["previous_boot"], first)

    def test_bootstrap_requires_root_on_the_private_disk_boot(self):
        old = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        new = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
        mumu = Mock()
        mumu.start.return_value.shell.return_value = new + "\n2000"
        mumu.connect.return_value.shell.return_value = new + "\n0"
        mumu.settings.return_value = {"vmRootEnable": True}
        with patch("src.ksu_emulator.install.time.sleep"):
            adb = boot_with_vendor_root(mumu, 2, old, [], enabled=True)
        self.assertIs(adb, mumu.connect.return_value)
        mumu.configure.assert_called_once_with(2, vmRootEnable=True, systemWritable=True)

    def test_partial_install_is_rejected_before_vendor_root_or_shutdown(self):
        mumu = Mock()
        mumu.info.return_value = {"state": "running"}
        mumu.settings.return_value = {"vmRootEnable": False, "systemFilePermissionType": 1}
        mumu.start.return_value.shell.side_effect = ["package:/data/app/manager.apk", ""]
        with patch("src.ksu_emulator.install.validate_bundle", return_value={"profile": self.profile}), \
             self.assertRaisesRegex(Error, "incomplete"):
            install(mumu, 0, Path("unused"))
        mumu.configure.assert_not_called()
        mumu.stop.assert_not_called()

    def test_upgrade_rejects_changed_driver_before_upload(self):
        mumu = Mock()
        mumu.settings.return_value = {"vmRootEnable": False, "systemFilePermissionType": 1}
        manifest = {"profile": self.profile}
        with patch("src.ksu_emulator.install.validate_bundle", return_value=manifest), \
             patch("src.ksu_emulator.install.probe", return_value={**self.profile, "vendor_module_sha256": "changed"}), \
             self.assertRaisesRegex(Error, "running kernel"):
            upgrade(mumu, 0, Path("unused"))
        mumu.connect.return_value.push.assert_not_called()
        mumu.connect.return_value.su.assert_not_called()
        mumu.stop.assert_not_called()

    def test_upgrade_rejects_corrupt_upload_before_manager_or_system_write(self):
        mumu = Mock()
        mumu.settings.return_value = {"vmRootEnable": False, "systemFilePermissionType": 1}
        adb = mumu.connect.return_value
        adb.su.side_effect = lambda command, **kw: "0" if command == "id -u" else ""
        adb.shell.return_value = "0"
        manifest = {"profile": self.profile, "files": dict.fromkeys(FILES, "a" * 64)}
        with tempfile.TemporaryDirectory() as tmp, \
             patch("src.ksu_emulator.install.ROOT", Path(tmp)), \
             patch("src.ksu_emulator.install.validate_bundle", return_value=manifest), \
             patch("src.ksu_emulator.install.probe", return_value={**self.profile, "installer_ready": "1"}), \
             self.assertRaisesRegex(Error, "uploaded core"):
            upgrade(mumu, 0, Path("unused"))
        adb.call.assert_not_called()
        self.assertFalse(any("remount" in call.args[0] for call in adb.su.call_args_list))
        mumu.stop.assert_not_called()

    def test_ambiguous_manager_release_requires_explicit_choice(self):
        release = {"assets": [{"name": "one-release.apk"}, {"name": "two-release.apk"}]}
        with self.assertRaises(Error):
            select_manager(release)
        self.assertEqual(select_manager(release, "two-release.apk")["name"], "two-release.apk")

    def test_upgrade_retries_readonly_remount_when_shutdown_fails(self):
        mumu = Mock()
        mumu.settings.return_value = {"vmRootEnable": False, "systemFilePermissionType": 1}
        mumu.stop.side_effect = Error("shutdown failed")
        adb = mumu.connect.return_value
        digest = "a" * 64
        def su(command, **kw):
            if command == "id -u":
                return "0"
            if command.startswith("sha256sum "):
                return "\n".join(digest + "  " + path for path in command.split()[1:])
            return ""
        adb.su.side_effect = su
        adb.shell.return_value = "0"
        manifest = {"profile": self.profile, "files": dict.fromkeys(FILES, digest)}
        with tempfile.TemporaryDirectory() as tmp, \
             patch("src.ksu_emulator.install.ROOT", Path(tmp)), \
             patch("src.ksu_emulator.install.validate_bundle", return_value=manifest), \
             patch("src.ksu_emulator.install.probe", return_value={**self.profile, "installer_ready": "1"}), \
             self.assertRaisesRegex(Error, "shutdown failed"):
            upgrade(mumu, 0, Path("unused"))
        remounts = [call for call in adb.su.call_args_list if call.args[0] == "mount -o remount,ro /system"]
        self.assertEqual(len(remounts), 2)

    def test_hidden_module_requires_real_api_evidence(self):
        mumu = Mock()
        adb = mumu.connect.return_value
        evidence = {**self.profile, "kernel_modules": "vaddress 100 0", "installer_ready": "1"}
        adb.shell.side_effect = lambda command: "running" if command.startswith("getprop ") else json.dumps({'version': self.profile['ksu_version'], 'uapi': self.profile['build']['uapi_version']})
        with patch("src.ksu_emulator.install.probe", return_value=evidence.copy()):
            result = verify(mumu, 2)
        self.assertFalse(result["kernel_module_listed"])
        self.assertTrue(result["persistent_install_ready"])
        adb.shell.side_effect = lambda command: "running" if command.startswith("getprop ") else '{"version":1,"uapi":5}'
        with patch("src.ksu_emulator.install.probe", return_value=evidence.copy()):
            self.assertFalse(verify(mumu, 2)["persistent_install_ready"])

    def test_fresh_install_does_not_require_pregranting_shell_root(self):
        mumu = Mock()
        def shell(command):
            if command.startswith("getprop "):
                return "running"
            raise Error("No control fd for unapproved Shell")
        mumu.connect.return_value.shell.side_effect = shell
        evidence = {**self.profile, "kernel_modules": "kernelsu 380928 1 - Live", "installer_ready": "1"}
        with patch("src.ksu_emulator.install.probe", return_value=evidence):
            self.assertTrue(verify(mumu, 2)["persistent_install_ready"])

    def test_failed_cleanup_service_prevents_healthy_install_result(self):
        mumu = Mock()
        mumu.connect.return_value.shell.side_effect = lambda command: "restarting" if command.startswith("getprop ") else json.dumps({'version': self.profile['ksu_version'], 'uapi': self.profile['build']['uapi_version']})
        evidence = {**self.profile, "kernel_modules": "", "installer_ready": "1"}
        with patch("src.ksu_emulator.install.probe", return_value=evidence):
            result = verify(mumu, 2)
        self.assertFalse(result["disk_cleanup_ready"])
        self.assertFalse(result["persistent_install_ready"])

    def test_cleanup_process_accepts_proc_nul_and_rejects_extra_capabilities(self):
        mumu = Mock()
        adb = mumu.connect.return_value
        api = json.dumps({'version': self.profile['ksu_version'], 'uapi': self.profile['build']['uapi_version']})
        adb.shell.side_effect = lambda command: "running" if command.startswith("getprop ") else api
        state = ("u:r:mumu_disk_cleanup:s0\0Uid:\t1000\t1000\t1000\t1000\n"
                 "CapEff:\t0000000000200000\nCapPrm:\t0000000000200000\n"
                 "CapBnd:\t0000000000200000\nNoNewPrivs:\t1\nSeccomp:\t2\n")
        evidence = {**self.profile, "kernel_modules": "", "installer_ready": "1"}
        for process_state, expected in ((state, True),
                (state.replace("CapEff:\t0000000000200000", "CapEff:\t0000000000200001"), False)):
            with self.subTest(expected=expected):
                adb.su.side_effect = [f"uid=0(root)\nKernel Version: {self.profile['ksu_version']}", api, process_state]
                with patch("src.ksu_emulator.install.probe", return_value=evidence.copy()):
                    result = verify(mumu, 2, root=True)
                self.assertEqual(result["disk_cleanup_ready"], expected)
                self.assertEqual(result["persistent_install_ready"], expected)


if __name__ == "__main__":
    unittest.main()
