#!/usr/bin/env python3
"""Control-FD revocation and filesystem identity regressions on an explicit guest."""
import argparse
import json
import shlex
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from ksu_emulator.common import ROOT, Error, load_profile, save_json, sha256
from ksu_emulator.mumu import MuMu

PACKAGE = "io.github.kernelsuemulator.probe"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance", type=int, required=True)
    args = parser.parse_args()
    adb = MuMu().connect(args.instance)
    profile = load_profile()
    if adb.su("cat /sys/fs/selinux/enforce") != "1":
        raise Error("Requires real SELinux enforcement")
    if adb.shell("pm path " + PACKAGE, check=False) or "uid:19999" in adb.shell("pm list packages -U"):
        raise Error("Diagnostic package or UID already occupied; preserve it and use a lab instance")
    base = "/data/local/tmp/ksu-modern-" + uuid.uuid4().hex[:12]
    output = ROOT / "out/audit" / (base.rsplit("/", 1)[-1] + ".json")
    apk = ROOT / "out/guest-tests/android/probe.apk"
    canary = "/data/local/tmp/ksu-selinux-canary"
    if adb.su(f"if [ -e {canary} ]; then echo occupied; fi"):
        raise Error("The diagnostic canary already exists")
    report = {"instance": args.instance, "passed": False,
              "boot_id": adb.su("cat /proc/sys/kernel/random/boot_id"),
              "artifacts": adb.su("sha256sum /system/etc/ksu-emulator/kernelsu.ko /data/adb/ksud "
                                  "/data/adb/modules/mumu_susfs/susfs_guard_lkm.ko /data/adb/modules/mumu_susfs/ksu_susfs"),
              "apk_sha256": sha256(apk), "cases": {}}
    installed = False

    def app_report(predicate):
        deadline = time.monotonic() + 25
        last = None
        while time.monotonic() < deadline:
            try:
                last = json.loads(adb.su(f"cat /data/user/0/{PACKAGE}/files/report.json", check=False))
                if predicate(last):
                    return last
            except (Error, ValueError):
                pass
            time.sleep(0.25)
        raise Error("App observation timed out: " + json.dumps(last))

    def launch():
        adb.shell("am force-stop " + PACKAGE)
        adb.su(f"rm -f /data/user/0/{PACKAGE}/files/report.json")
        adb.shell(f"am start -W -n {PACKAGE}/.ProbeActivity --ez request_root true")

    def grant(allowed):
        value = {"key": PACKAGE, "allow_su": allowed}
        if allowed:
            value["root"] = {"use_default": True, "uid": 0, "gid": 0, "groups": [], "capabilities": [],
                             "selinux_domain": "u:r:ksu:s0", "namespace": "inherited", "flags": []}
        else:
            value["non_root"] = {"use_default": True, "umount_modules": True}
        adb.su("printf '%s' " + shlex.quote(json.dumps(value)) + " | /data/adb/ksud profile set -")

    try:
        adb.shell("mkdir -m 0755 " + base)
        for name in ("control_probe", "overlay_identity", "path_probe"):
            local = ROOT / "out/guest-tests/native" / name
            adb.push(local, base + "/" + name)
            report.setdefault("probe_hashes", {})[name] = sha256(local)
        adb.su(f"chmod 755 {base}/*; chcon u:object_r:system_file:s0 {base} {base}/*")
        report["cases"]["root_control"] = adb.su(base + "/control_probe")
        report["cases"]["uapi7_snapshot_event"] = adb.su(base + "/control_probe snapshot")
        report["cases"]["inherited_fd"] = adb.su(base + "/control_probe inherited")
        report["cases"]["shell_adb_only_setting"] = adb.su("/data/adb/ksud feature get 6")
        if "Value: 1" in report["cases"]["shell_adb_only_setting"]:
            report["cases"]["orphan_shell"] = adb.su(base + "/control_probe orphan-shell")
        else:
            report["cases"]["orphan_shell"] = "not exercised: owner has disabled the ancestry restriction"
        overlay = adb.su(
            f"set -e; mkdir {base}/lower {base}/upper {base}/work {base}/merged; "
            f"mkdir {base}/lower/dir; printf original > {base}/lower/shared; "
            f"printf upper > {base}/upper/upper-only; chmod -R 755 {base}; "
            f"chcon -R u:object_r:system_file:s0 {base}; "
            f"mount -t overlay overlay -o lowerdir={base}/lower,upperdir={base}/upper,workdir={base}/work {base}/merged; "
            f"trap 'umount {base}/merged' EXIT; printf replacement > {base}/merged/shared; "
            f"{base}/overlay_identity {base}/merged/dir; "
            f"{base}/overlay_identity {base}/merged/shared; "
            f"{base}/overlay_identity {base}/merged/upper-only")
        if overlay.count("consistent=1") != 3:
            raise Error("Overlay identity changed across specialization: " + overlay)
        report["cases"]["overlay_identity"] = overlay
        adb.call("install", apk, timeout=120)
        installed = True
        adb.su(f"printf protected > {canary}; chmod 644 {canary}; chcon u:object_r:system_data_file:s0 {canary}")
        launch()
        ordinary = app_report(lambda r: r["root"] != "not requested" and r["uiTicks"] >= 4)
        if ordinary["control"]["freshFd"] or "uid=0(" in ordinary["root"] or "EACCES" not in ordinary["protectedRead"]:
            raise Error("Ordinary app authorization/isolation failed: " + json.dumps(ordinary))
        report["cases"]["ordinary_app"] = ordinary
        if ordinary["control"]["seccomp"] != 2 or ordinary["control"]["seccompProbeSignal"] != 31:
            raise Error("Expected a real app seccomp denial of the child's reboot syscall")
        grant(True)
        # The control descriptor is installed at specialization. Granting an
        # already-running app does not inject a new descriptor into its table.
        launch()
        granted = app_report(lambda r: r["control"]["infoRc"] == 0)
        pid = adb.shell("pidof " + PACKAGE)
        if (granted["control"]["version"], granted["control"]["uapi"]) != (profile["ksu_version"], profile["build"]["uapi_version"]):
            raise Error("Granted app saw the wrong kernel/userspace contract")
        report["cases"]["granted_app"] = granted
        if granted["control"]["seccomp"] != 2 or granted["control"]["seccompProbeSignal"] != 31:
            raise Error("Granted app lost its real seccomp filter")
        grant(False)
        revoked = app_report(lambda r: r["control"]["retainedFd"] and not r["control"]["freshFd"]
                             and r["control"]["infoRc"] == -1 and r["control"]["infoErrno"] == 1)
        if adb.shell("pidof " + PACKAGE) != pid:
            raise Error("App restarted during the retained-FD revocation test")
        report["cases"]["revoke_without_restart"] = revoked
        if revoked["control"]["seccomp"] != 2:
            raise Error("Revocation changed the app filter")
        launch()
        denied = app_report(lambda r: r["root"] != "not requested")
        if "uid=0(" in denied["root"] or denied["control"]["freshFd"] or denied["control"]["seccomp"] != 2:
            raise Error("Revoked app regained root")
        report["cases"]["revoked_su"] = denied["root"]
        grant(True)
        launch()
        root_app = app_report(lambda r: r["root"] != "not requested" and r["sensorEvents"] > 0
                              and r["audioFrames"] > 0 and r["https"] != "pending")
        if "uid=0(root)" not in root_app["root"] or "EACCES" not in root_app["protectedRead"]:
            raise Error("Root child or ordinary app isolation failed: " + json.dumps(root_app))
        report["cases"]["granted_su_and_services"] = root_app
        report["cases"]["system_uid_profile"] = json.loads(adb.su("/data/adb/ksud profile get android"))
        if report["cases"]["system_uid_profile"]["allow_su"]:
            raise Error("Unexpected broad UID-1000 root grant")
        report["cases"]["actual_enforcement"] = adb.su("cat /sys/fs/selinux/enforce")
        if report["cases"]["actual_enforcement"] != "1":
            raise Error("Enforcement changed during qualification")
        report["passed"] = True
    except Exception as exc:
        report["error"] = str(exc)
        raise
    finally:
        save_json(output, report)
        if installed:
            try:
                grant(False)
            finally:
                adb.call("uninstall", PACKAGE, check=False)
        adb.su(f"rm -rf {base}; rm -f {canary}", check=False)
        print(output)


if __name__ == "__main__":
    main()
