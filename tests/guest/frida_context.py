"""Artifact and setting provenance shared by the Frida qualification suites."""
import hashlib
import importlib.metadata
from pathlib import Path

import frida_tools


def context(adb):
    bridge = Path(frida_tools.__file__).parent / "bridges/java.js"
    return {
        "serial": adb.serial,
        "boot_id": adb.su("cat /proc/sys/kernel/random/boot_id"),
        "artifact_hashes": adb.su(
            "sha256sum /system/etc/ksu-emulator/kernelsu.ko /data/adb/ksud "
            "/data/adb/modules/mumu_susfs/susfs_guard_lkm.ko "
            "/data/adb/modules/mumu_susfs/ksu_susfs /data/local/tmp/uf-server "
            "/system/etc/init/ksu-emulator.rc /system/etc/ksu-emulator/payload.sha256 "
            "/vendor/etc/selinux/precompiled_sepolicy"
        ),
        "shell_restriction": adb.su("/data/adb/ksud feature get 6"),
        "actual_selinux_enforcing": adb.su("cat /sys/fs/selinux/enforce"),
        "client": importlib.metadata.version("frida"),
        "tools": importlib.metadata.version("frida-tools"),
        "bridge_sha256": hashlib.sha256(bridge.read_bytes()).hexdigest(),
    }
