import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from src.ksu_emulator.bundle import render_boot_script
from src.ksu_emulator.common import ROOT, load_profile


@unittest.skipIf(os.name == "nt" or not shutil.which("sh"), "Requires a POSIX shell")
class CoreBootTests(unittest.TestCase):
    def run_boot(self, fail="", bad_daemon=False):
        profile = load_profile()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            payload, data, commands, props = [root / x for x in ("payload", "adb", "bin", "props")]
            for path in (payload, data, commands, props):
                path.mkdir()
            (root / "modules").write_text("")
            stubs = {
                "uname": 'if [ "$1" = -r ]; then printf "%s" "$TEST_RELEASE"; else printf "%s" "$TEST_VERSION"; fi\n',
                "setprop": 'printf "%s" "${2-}" >"$TEST_PROPS/$1"\n',
                "sha256sum": '''[ "$1" != -c ] || exit 0
case "$1" in
    */ksud) printf '%s  %s\\n' "$TEST_DAEMON_HASH" "$1" ;;
    *) printf '%s  %s\\n' "$TEST_CONFIG_HASH" "$1" ;;
esac
''',
            }
            for name, body in stubs.items():
                path = commands / name
                path.write_text("#!/bin/sh\nset -eu\n" + body)
                path.chmod(0o755)
            daemon = payload / "ksud"
            daemon.write_text('''#!/bin/sh
set -eu
printf '%s\\n' "$*" >>"$TEST_CALLS"
[ "$1" != "$TEST_FAIL" ] || exit 42
case "$1" in
  install) cp "$0" "$TEST_DATA/ksud" ;;
  debug) printf 'Kernel Version: %s\\n' "$TEST_KSU_VERSION" ;;
esac
''')
            daemon.chmod(0o755)
            probe = payload / "ksu-probe"
            probe.write_text('#!/bin/sh\nprintf \'{"uapi":%s}\\n\' "$TEST_UAPI"\n')
            probe.chmod(0o755)
            script = render_boot_script(profile).replace("/system/etc/ksu-emulator", str(payload))
            script = script.replace("/data/adb", str(data)).replace("/proc/modules", str(root / "modules"))
            boot = root / "boot.sh"
            boot.write_text(script)
            env = {**os.environ, "PATH": str(commands) + os.pathsep + os.defpath,
                   "TEST_RELEASE": profile["kernel_release"], "TEST_VERSION": profile["kernel_version"],
                   "TEST_CONFIG_HASH": profile["config_gz_sha256"], "TEST_PROPS": str(props),
                   "TEST_DATA": str(data), "TEST_CALLS": str(root / "calls"), "TEST_FAIL": fail,
                   "TEST_KSU_VERSION": str(profile["ksu_version"]), "TEST_UAPI": str(profile["build"]["uapi_version"]),
                   "TEST_DAEMON_HASH": "0" * 64 if bad_daemon else profile["ksud_sha256"]}
            result = subprocess.run(["sh", str(boot)], env=env, capture_output=True, timeout=10)
            return result.returncode, {p.name: p.read_text() for p in props.iterdir()}, (root / "calls").read_text()

    def test_stage_order_and_ready_after_completion(self):
        code, props, calls = self.run_boot()
        self.assertEqual(code, 0)
        self.assertEqual(props["sys.ksu_emulator.ready"], "1")
        self.assertEqual(props["sys.ksu_emulator.status"], "ready")
        self.assertLess(calls.index("install\n"), calls.index("post-fs-data\n"))

    def test_failed_stages_never_publish_ready(self):
        for stage in ("insmod", "install", "post-fs-data", "sepolicy"):
            with self.subTest(stage=stage):
                code, props, calls = self.run_boot(fail=stage)
                self.assertEqual(code, 42)
                self.assertEqual(props["sys.ksu_emulator.ready"], "0")
                self.assertEqual(props["sys.ksu_emulator.status"], "failed:42")
                if stage in ("insmod", "install"):
                    self.assertNotIn("post-fs-data\n", calls)

    def test_wrong_installed_daemon_blocks_boot_stages(self):
        code, props, calls = self.run_boot(bad_daemon=True)
        self.assertEqual(code, 28)
        self.assertEqual(props["sys.ksu_emulator.ready"], "0")
        self.assertEqual(props["sys.ksu_emulator.status"], "failed:28")
        self.assertNotIn("post-fs-data\n", calls)


@unittest.skipIf(os.name == "nt" or not shutil.which("sh"), "Requires a POSIX shell")
class SharedMountStartupTests(unittest.TestCase):
    def boot(self, *, helper_exit=0, wrong_mount=False, wrong_private_context=False):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            commands, props = root / "bin", root / "props"
            commands.mkdir()
            props.mkdir()
            for name, body in {
                "setprop": 'printf "%s" "${2-}" >"$TEST_PROPS/$1"\n',
                "runcon": 'exit "$TEST_HELPER_EXIT"\n',
            }.items():
                path = commands / name
                path.write_text("#!/bin/sh\n" + body)
                path.chmod(0o755)
            mounts = root / "mounts"
            mounts.write_text("".join(
                f"{tag} /mnt/shared/{tag} 9p rw,nosuid,nodev,noexec,fscontext=u:object_r:mumu_shared_fs:s0,context=u:object_r:{'mumu_private_shared_file' if tag == 'private_shared' else 'mumu_shared_file'}:s0 0 0\n"
                for tag in ("MuMu12Shared", "global_shared", "private_shared")))
            if wrong_mount:
                mounts.write_text(mounts.read_text().replace("global_shared /mnt", "unrelated /mnt"))
            if wrong_private_context:
                mounts.write_text(mounts.read_text().replace("mumu_private_shared_file", "mumu_shared_file"))
            script = (ROOT / "scripts/mumu-shared-mounts.sh").read_text()
            script = script.replace("/system/bin/runcon", str(commands / "runcon"))
            script = script.replace("/data/adb", str(root / "adb")).replace("/proc/mounts", str(mounts))
            path = root / "startup.sh"
            path.write_text(script)
            env = {**os.environ, "PATH": str(commands) + os.pathsep + os.defpath,
                   "TEST_PROPS": str(props), "TEST_HELPER_EXIT": str(helper_exit)}
            result = subprocess.run(["sh", str(path)], env=env, capture_output=True, timeout=10)
            return result.returncode, {p.name: p.read_text() for p in props.iterdir()}

    def test_readiness_requires_the_expected_mounts(self):
        code, props = self.boot()
        self.assertEqual(code, 0)
        self.assertEqual(props["sys.ksu_mumu.shared_ready"], "1")
        code, props = self.boot(wrong_mount=True)
        self.assertEqual(code, 29)
        self.assertEqual(props["sys.ksu_mumu.shared_ready"], "0")
        self.assertEqual(props["sys.ksu_mumu.shared_status"], "failed:29")
        code, props = self.boot(wrong_private_context=True)
        self.assertEqual(code, 29)
        self.assertEqual(props["sys.ksu_mumu.shared_ready"], "0")

    def test_helper_failure_is_reported(self):
        code, props = self.boot(helper_exit=42)
        self.assertEqual(code, 42)
        self.assertEqual(props["sys.ksu_mumu.shared_ready"], "0")
        self.assertEqual(props["sys.ksu_mumu.shared_status"], "failed:42")
