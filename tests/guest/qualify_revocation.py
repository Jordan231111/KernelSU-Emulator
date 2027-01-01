#!/usr/bin/env python3
"""Real app filter preservation, same-process revocation and existing root helpers."""
import argparse
import json
import shlex
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from ksu_emulator.common import ROOT, Error, save_json, sha256
from ksu_emulator.mumu import MuMu

PACKAGE = "io.github.kernelsuemulator.probe"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance", type=int, required=True)
    args = parser.parse_args()
    adb = MuMu().connect(args.instance)
    if adb.shell("pm path " + PACKAGE, check=False):
        raise Error("The owned diagnostic package already exists; use a clean lab")
    output = ROOT / "out/audit" / ("revocation-" + uuid.uuid4().hex[:12] + ".json")
    apk = ROOT / "out/guest-tests/android/probe.apk"
    report = {"instance": args.instance, "boot_id": adb.su("cat /proc/sys/kernel/random/boot_id"),
              "artifacts": adb.su("sha256sum /system/etc/ksu-emulator/kernelsu.ko /data/adb/ksud /data/adb/modules/mumu_susfs/susfs_guard_lkm.ko"),
              "apk_sha256": sha256(apk), "cases": {}, "passed": False}
    helper = None

    def grant(allowed):
        value = {"key": PACKAGE, "allow_su": allowed}
        if allowed:
            value["root"] = {"use_default": True, "uid": 0, "gid": 0, "groups": [], "capabilities": [],
                             "selinux_domain": "u:r:ksu:s0", "namespace": "inherited", "flags": []}
        else:
            value["non_root"] = {"use_default": True, "umount_modules": True}
        adb.su("printf '%s' " + shlex.quote(json.dumps(value)) + " | /data/adb/ksud profile set -")

    def read_app(predicate):
        deadline = time.monotonic() + 25
        last = None
        while time.monotonic() < deadline:
            try:
                last = json.loads(adb.su(f"cat /data/user/0/{PACKAGE}/files/report.json", check=False))
                if predicate(last):
                    return last
            except (Error, ValueError):
                pass
            time.sleep(0.2)
        raise Error("App observation timed out: " + json.dumps(last))

    def launch(hold=0):
        adb.shell("am force-stop " + PACKAGE)
        adb.su(f"rm -f /data/user/0/{PACKAGE}/files/report.json")
        adb.shell(f"am start -W -n {PACKAGE}/.ProbeActivity --ez request_root true --ei root_hold_seconds {hold}")

    def process(pid):
        raw = adb.su(f"cat /proc/{pid}/stat", check=False)
        if not raw:
            return None
        tail = raw.rsplit(")", 1)[1].split()
        status = adb.su(f"cat /proc/{pid}/status", check=False)
        fields = {line.split(":", 1)[0]: line.split(":", 1)[1].strip() for line in status.splitlines() if ":" in line}
        return {"pid": pid, "start_time": tail[19], "uid": fields.get("Uid"),
                "seccomp": fields.get("Seccomp"), "state": fields.get("State"),
                "cmdline": adb.su(f"cat /proc/{pid}/cmdline", check=False).replace("\0", " ")}

    try:
        adb.call("install", apk, timeout=120)
        grant(False)
        launch()
        ordinary = read_app(lambda r: r["root"] != "not requested" and r["uiTicks"] >= 3)
        assert ordinary["control"]["seccomp"] == 2 and ordinary["control"]["seccompProbeSignal"] == 31
        assert not ordinary["control"]["freshFd"] and "uid=0(" not in ordinary["root"]
        report["cases"]["ordinary"] = ordinary
        ordinary_pid = adb.shell("pidof " + PACKAGE)
        grant(True)
        time.sleep(1)
        same = read_app(lambda r: r["uiTicks"] > ordinary["uiTicks"])
        assert adb.shell("pidof " + PACKAGE) == ordinary_pid
        assert same["control"]["seccomp"] == 2 and not same["control"]["retainedFd"]
        report["cases"]["grant_requires_restart_for_control_fd"] = same
        launch(120)
        granted = read_app(lambda r: r["control"]["infoRc"] == 0 and "uid=0(root)" in r["root"])
        assert granted["control"]["seccomp"] == 2 and granted["control"]["seccompProbeSignal"] == 31
        app_pid = adb.shell("pidof " + PACKAGE)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            value = adb.su(f"cat /data/user/0/{PACKAGE}/files/root-helper.pid", check=False)
            if value.isdigit():
                helper = process(int(value))
                if helper:
                    break
            time.sleep(0.1)
        assert helper and helper["uid"].split() == ["0"] * 4 and helper["seccomp"] == "0"
        report["cases"]["granted_app"] = granted
        report["cases"]["existing_root_helper"] = helper
        grant(False)
        revoked = read_app(lambda r: r["control"]["retainedFd"] and r["control"]["infoErrno"] == 1)
        assert adb.shell("pidof " + PACKAGE) == app_pid and revoked["control"]["seccomp"] == 2
        after = process(helper["pid"])
        assert after and after["start_time"] == helper["start_time"] and after["uid"].split() == ["0"] * 4
        report["cases"]["same_process_revocation"] = revoked
        report["cases"]["helper_remains_privileged_after_revocation"] = after
        adb.shell("am force-stop " + PACKAGE)
        report["cases"]["helper_after_app_force_stop"] = process(helper["pid"])
        launch()
        restarted = read_app(lambda r: r["root"] != "not requested" and r["uiTicks"] >= 3)
        assert restarted["control"]["seccomp"] == 2 and not restarted["control"]["freshFd"]
        assert "uid=0(" not in restarted["root"]
        report["cases"]["restart_after_revocation"] = restarted
        assert adb.su("cat /sys/fs/selinux/enforce") == "1"
        report["passed"] = True
    except Exception as exc:
        report["error"] = str(exc)
        raise
    finally:
        if helper:
            current = process(helper["pid"])
            if current and current["start_time"] == helper["start_time"]:
                adb.su(f"kill -TERM {helper['pid']}", check=False)
        grant(False)
        adb.call("uninstall", PACKAGE, check=False)
        save_json(output, report)
        print(output)


if __name__ == "__main__":
    main()
