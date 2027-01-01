#!/usr/bin/env python3
"""Restart Android's framework in an explicitly selected disposable MuMu lab.

Checks ordered volume recovery, actual shared mounts in init/Zygote namespaces,
native APK installation, surviving core services and ordinary-app enforcement.
"""
import argparse
import json
import re
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from ksu_emulator.common import ROOT, Error, save_json, sha256
from ksu_emulator.install import verify
from ksu_emulator.mumu import MuMu

PACKAGE = "io.github.kernelsuemulator.probe"
TAGS = ("MuMu12Shared", "global_shared", "private_shared")


def mounts(text):
    result = {}
    for line in text.splitlines():
        left, separator, right = line.partition(" - ")
        if not separator:
            continue
        fields, fs = left.split(), right.split()
        if len(fields) < 6 or len(fs) < 3:
            continue
        for tag in TAGS:
            if fields[4] == "/mnt/shared/" + tag and fs[:2] == ["9p", tag]:
                assert tag not in result, "Unexpected overmount at " + fields[4]
                assert {"nosuid", "nodev", "noexec"} <= set(fields[5].split(","))
                result[tag] = fields[2]
    if set(result) != set(TAGS):
        raise Error("Required fixed shares missing: " + str(result))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance", type=int, required=True)
    parser.add_argument("--repeats", type=int, default=2)
    args = parser.parse_args()
    m = MuMu(); adb = m.connect(args.instance)
    boot = adb.shell("cat /proc/sys/kernel/random/boot_id")
    output = ROOT / "out/audit" / ("framework-restart-" + uuid.uuid4().hex[:12] + ".json")
    report = {"instance": args.instance, "boot_id": boot, "passed": False, "runs": [],
              "apk_sha256": sha256(ROOT / "out/guest-tests/android/probe.apk"),
              "artifacts": adb.su("sha256sum /system/etc/ksu-emulator/kernelsu.ko "
                                  "/data/adb/modules/mumu_susfs/susfs_guard_lkm.ko "
                                  "/system/etc/ksu-emulator/mumu-shared-mounts /system/etc/init/ksu-emulator.rc "
                                  "/system/etc/init/hw/init.rc /vendor/etc/selinux/precompiled_sepolicy")}
    try:
        for repeat in range(args.repeats):
            before = {name: adb.shell("pidof " + name) for name in ("zygote64", "system_server", "vold")}
            cleanup_pid = adb.su("pidof mumu-disk-clea", check=False)
            before_mounts = mounts(adb.su("cat /proc/1/mountinfo"))
            row = {"before": before, "disk_cleanup_pid_before": cleanup_pid, "mount_devices_before": before_mounts}
            report["runs"].append(row)
            adb.su("setprop ctl.restart zygote")
            started = time.monotonic()
            last = None
            while time.monotonic() - started < 50:
                time.sleep(.5)
                try:
                    adb = m.connect(args.instance)
                    if adb.shell("cat /proc/sys/kernel/random/boot_id") != boot:
                        raise AssertionError("Framework restart caused a kernel reboot")
                    after = {name: adb.shell("pidof " + name, check=False) for name in before}
                    if any(not after[name] for name in before):
                        continue
                    if any(after[name] == before[name] for name in ("zygote64", "system_server")):
                        continue
                    if after["vold"] != before["vold"]:
                        raise AssertionError("Framework restart unexpectedly replaced vold")
                    actual = mounts(adb.su("cat /proc/1/mountinfo"))
                    zygote = mounts(adb.su("cat /proc/" + after["zygote64"] + "/mountinfo"))
                    if actual != zygote or adb.shell("getprop sys.ksu_mumu.shared_ready") != "1":
                        continue
                    assert actual == before_mounts, "Framework restart replaced an unrelated host share"
                    if not verify(m, args.instance, root=True)["persistent_install_ready"]:
                        continue
                    row.update(after=after, init_mount_devices=actual, zygote_mount_devices=zygote,
                               recovery_seconds=time.monotonic() - started)
                    break
                except Error as error:
                    last = str(error)
            else:
                raise Error("Framework/shares did not recover: " + str(last))
            row["native_install"] = m.call("control", str(args.instance), "--action", "install_apk",
                                           "--path", str(ROOT / "out/guest-tests/android/probe.apk"))
            adb.shell("am force-stop " + PACKAGE)
            adb.su("rm -f /data/user/0/" + PACKAGE + "/files/report.json")
            row["native_open"] = m.open_app(args.instance, PACKAGE)
            time.sleep(3)
            app = json.loads(adb.su("cat /data/user/0/" + PACKAGE + "/files/report.json"))
            assert app["uid"] >= 10000 and app["control"]["seccomp"] == 2
            assert app["control"]["seccompProbeSignal"] == 31 and app["glFrames"] > 0
            assert app["control"]["netlinkErrnos"] == [13, 0, 0]
            assert adb.su("cat /sys/fs/selinux/enforce") == "1"
            assert not json.loads(adb.su("/data/adb/ksud profile get android"))["allow_su"]
            row["app"] = app
            row["disk_cleanup_pid_after"] = adb.su("pidof mumu-disk-clea", check=False)
            if cleanup_pid:
                assert row["disk_cleanup_pid_after"] == cleanup_pid
            row["passed"] = True
            save_json(output, report)
            print("PASS framework restart", repeat, flush=True)
        report["passed"] = True
    except Exception as error:
        report["error"] = str(error)
        raise
    finally:
        save_json(output, report)
        print(output)


if __name__ == "__main__":
    main()
