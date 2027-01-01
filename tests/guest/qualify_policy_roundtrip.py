#!/usr/bin/env python3
"""Verify real Android netlink enforcement survives policy reloads in a lab.

Requires the owned diagnostic APK and matching Frida server already installed.
It restores the initial policy and Shell setting, and removes its own inputs.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import re
import shlex
import struct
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
    installed = adb.shell("pm path " + PACKAGE)
    if not installed.startswith("package:/") or len(installed.splitlines()) != 1:
        raise Error("Install the owned diagnostic APK first")
    if adb.su("sha256sum " + shlex.quote(installed[8:])).split()[0] != sha256(ROOT / "out/guest-tests/android/probe.apk"):
        raise Error("Diagnostic APK differs from this checkout's fixture")
    if adb.su("pidof uf-server", check=False):
        raise Error("Stop the lab Frida server before collecting the baseline")
    canary = "/data/local/tmp/ksu-selinux-canary"
    if adb.su("test -e " + canary + " && echo occupied", check=False):
        raise Error("The diagnostic canary is already occupied")
    original = re.search(r"^Value: ([01])$", adb.su("/data/adb/ksud feature get 6"), re.M).group(1)
    base = "/data/local/tmp/ksu-policy-" + uuid.uuid4().hex
    output = ROOT / "out/audit" / (base.rsplit("/", 1)[-1] + ".json")
    report = {"instance": args.instance, "passed": False, "cases": {},
              "boot_id": adb.su("cat /proc/sys/kernel/random/boot_id"),
              "artifacts": adb.su("sha256sum /system/etc/ksu-emulator/kernelsu.ko /data/adb/ksud "
                                  "/data/adb/modules/mumu_susfs/susfs_guard_lkm.ko /data/local/tmp/uf-server"),
              "probe_sha256": sha256(ROOT / "out/guest-tests/native/policy_roundtrip_probe"),
              "apk_sha256": sha256(ROOT / "out/guest-tests/android/probe.apk")}

    def exported(allow_busy=False):
        result = adb.call("shell", "-T", "su -c 'cat /sys/fs/selinux/policy'", check=False)
        if result.returncode:
            # Linux 4.19 sel_open_policy allows only one open policy per mount.
            if allow_busy and b"Device or resource busy" in result.stderr:
                return {"busy": True}
            raise Error("Policy export failed: " + result.stderr.decode(errors="replace"))
        data = result.stdout
        magic, length, identifier, version, config = struct.unpack("<II8sII", data[:24])
        assert (magic, length, identifier, version) == (0xf97cff8c, 8, b"SE Linux", 30)
        assert config & 0x80000000, hex(config)
        return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "config": config}

    def sample():
        time.sleep(2)
        value = json.loads(adb.su("cat /data/user/0/" + PACKAGE + "/files/report.json"))
        assert value["control"]["netlinkErrnos"] == [13, 0, 0], value
        assert value["control"]["seccomp"] == 2 and value["control"]["seccompProbeSignal"] == 31, value
        assert "EACCES" in value["protectedRead"], value
        assert adb.su("cat /sys/fs/selinux/enforce") == "1"
        return {"pid": int(adb.shell("pidof " + PACKAGE)), "control": value["control"],
                "protectedRead": value["protectedRead"], "policy": exported()}

    def stop_server():
        # This harness requires no initial server; only its own lab daemon is stopped.
        adb.su("for p in $(pidof uf-server); do kill \"$p\"; done", check=False)

    restored = False
    try:
        assert adb.bytes("printf '\\000\\015\\012\\377'; printf diagnostic >&2") == b"\x00\r\n\xff"
        try:
            adb.bytes("printf invalid-payload; printf expected-error >&2; exit 7")
        except Error:
            report["cases"]["binary_transport"] = {"preserved_bytes": True, "stderr_separate": True,
                                                    "remote_failure_rejected": True}
        else:
            raise Error("Binary transport ignored the guest command failure")
        report["cases"]["initial_export"] = exported()
        adb.shell("mkdir -m 0755 " + base)
        adb.push(ROOT / "out/guest-tests/native/policy_roundtrip_probe", base + "/reload")
        adb.su(f"chmod 755 {base}/reload; chcon u:object_r:system_file:s0 {base}/reload; "
               f"cat /sys/fs/selinux/policy > {base}/original; chmod 600 {base}/original; "
               f"printf protected > {canary}; chmod 644 {canary}; chcon u:object_r:system_data_file:s0 {canary}")
        # policydb_read/write canonicalizes the initially modified in-memory
        # database. Compare subsequent restorations to this same-rule round trip.
        report["cases"]["initial_reload"] = adb.su(base + "/reload " + base + "/original")
        report["cases"]["canonical_export"] = exported()
        adb.shell("am force-stop " + PACKAGE)
        adb.shell("am start -W -n " + PACKAGE + "/.ProbeActivity")
        report["cases"]["ordinary_before"] = sample()
        for mode in (1, 0):
            adb.su(f"/data/adb/ksud feature set 6 {mode}; /data/adb/ksud feature save")
            row = {}
            row["reload_missing_flag"] = adb.su(base + "/reload " + base + "/original --omit-route-flag")
            row["same_process_after_reload"] = sample()
            assert row["same_process_after_reload"]["pid"] == report["cases"]["ordinary_before"]["pid"]
            # Concurrent exports must remain complete, mutually consistent and protected.
            with ThreadPoolExecutor(max_workers=8) as pool:
                exports = list(pool.map(lambda _: exported(allow_busy=True), range(24)))
            complete = [x for x in exports if not x.get("busy")]
            assert complete and len({x["sha256"] for x in complete}) == 1
            row["concurrent_exports"] = {"count": len(exports), "workers": 8, "successful": len(complete),
                                         "kernel_ebusy": len(exports) - len(complete), "result": complete[0]}
            adb.su("/data/local/tmp/uf-server -D </dev/null >/dev/null 2>&1")
            row["server_started"] = bool(adb.su("pidof uf-server"))
            assert row["server_started"]
            row["with_server"] = sample()
            stop_server()
            row["after_server_stop"] = sample()
            row["original_reload"] = adb.su(base + "/reload " + base + "/original")
            report["cases"]["shell_" + str(mode)] = row
            save_json(output, report)
            print("PASS Shell setting", mode, flush=True)
        report["passed"] = True
    except Exception as exc:
        report["error"] = str(exc)
        raise
    finally:
        try:
            stop_server()
            if adb.su(f"test -s {base}/original && echo present", check=False):
                adb.su(base + "/reload " + base + "/original")
                restored = exported() == report["cases"]["canonical_export"]
            adb.su(f"/data/adb/ksud feature set 6 {original}; /data/adb/ksud feature save")
            adb.shell("am force-stop " + PACKAGE)
            adb.su(f"rm -rf {base}; rm -f {canary}")
        finally:
            report["original_policy_restored"] = restored
            if not restored:
                report["passed"] = False
            save_json(output, report)
            print(output)
    if not restored:
        raise Error("Original policy did not return to its canonical exported form")


if __name__ == "__main__":
    main()
