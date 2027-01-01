#!/usr/bin/env python3
"""Disposable installation/lifetime fixtures; never select an instance implicitly."""

import argparse
import json
import re
import sys
import time
import uuid
import zipfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from ksu_emulator.mumu import MuMu
from ksu_emulator.susfs import install_susfs, verify_susfs
from ksu_emulator.install import install, upgrade, verify
from ksu_emulator.hardening import wait_hardening
from ksu_emulator.common import ROOT, Error, save_json, sha256


def main():
    parser = argparse.ArgumentParser(
        description="Exercise updates, enablement, removal and boot-service lifetime on an explicit lab instance"
    )
    parser.add_argument("--instance", type=int, required=True)
    parser.add_argument("--core", type=Path, default=ROOT / "out/core")
    parser.add_argument("--susfs", type=Path, default=ROOT / "out/susfs")
    parser.add_argument("--experimental", action="store_true")
    args = parser.parse_args()
    index = args.instance
    m = MuMu()
    a = m.connect(index)
    if a.shell("pm path io.github.kernelsuemulator.probe", check=False):
        raise Error("Diagnostic package already exists")
    if not verify_susfs(m, index)["verified"]:
        raise Error("Requires the enabled, qualified SUSFS engine")
    original_shell = int(
        re.search(r"^Value: ([01])$", a.su("/data/adb/ksud feature get 6"), re.M).group(
            1
        )
    )
    r = {
        "instance": index,
        "cases": {},
        "artifacts": a.su(
            "sha256sum /system/etc/ksu-emulator/kernelsu.ko /data/adb/ksud /data/adb/modules/mumu_susfs/susfs_guard_lkm.ko"
        ),
    }
    output = (
        ROOT
        / "out/audit"
        / ("installation-lifecycle-" + uuid.uuid4().hex[:12] + ".json")
    )

    def save():
        save_json(output, r)

    try:
        r["cases"]["repeat_core"] = install(
            m, index, args.core, experimental=args.experimental
        )
        save()
        before = json.loads(a.su("/data/adb/ksud profile get com.android.shell"))
        a.su("/data/adb/ksud feature set 6 0; /data/adb/ksud feature save")
        upgrade(m, index, args.core, experimental=args.experimental)
        a = m.connect(index)
        r["cases"]["saved_shell_off"] = a.su("/data/adb/ksud feature get 6")
        assert "Value: 0" in r["cases"]["saved_shell_off"]
        assert (
            json.loads(a.su("/data/adb/ksud profile get com.android.shell")) == before
        )
        a.su("/data/adb/ksud feature set 6 1; /data/adb/ksud feature save")
        save()
        a.su("touch /data/adb/modules/mumu_susfs/disable")
        r["cases"]["disabled_update"] = install_susfs(
            m, index, args.susfs, args.experimental
        )
        assert r["cases"]["disabled_update"]["enabled"] is False
        a = m.connect(index)
        r["cases"]["disabled_api"] = a.su("/data/adb/ksud susfs support", check=False)
        assert a.shell("getprop sys.ksu_mumu.susfs_ready") != "1"
        save()
        a.su("rm /data/adb/modules/mumu_susfs/disable")
        r["cases"]["enabled_update"] = install_susfs(
            m, index, args.susfs, args.experimental
        )
        assert r["cases"]["enabled_update"]["verified"]
        a = m.connect(index)
        save()
        a.su("/data/adb/ksud module uninstall mumu_susfs")
        m.stop(index)
        a = m.start(index)
        assert wait_hardening(m, index, "mumu-pro-1.9.2-arm64")["verified"]
        assert a.shell("getprop sys.ksu_mumu.susfs_ready") != "1"
        assert not a.su("if [ -d /data/adb/modules/mumu_susfs ]; then echo remains; fi")
        r["cases"]["susfs_removal"] = True
        save()
        r["cases"]["susfs_reinstall"] = install_susfs(
            m, index, args.susfs, args.experimental
        )
        a = m.connect(index)
        save()
        # Disposable standard module exercises all three init stages and long-lived service descendants.
        ident = "ksu_audit_lifetime_" + uuid.uuid4().hex[:8]
        marker = "/data/local/tmp/" + ident
        if a.su("if [ -d /data/adb/modules/" + ident + " ]; then echo conflict; fi"):
            raise Error("Fixture already exists")
        with tempfile.TemporaryDirectory() as t:
            z = Path(t) / "lifetime.zip"
            with zipfile.ZipFile(z, "w") as f:
                f.writestr(
                    "module.prop",
                    "id="
                    + ident
                    + "\nname=KernelSU audit lifetime fixture\nversion=1\nversionCode=1\nauthor=KernelSU-Emulator\ndescription=Disposable boot lifetime check\n",
                )
                f.writestr("skip_mount", "")
                f.writestr(
                    "post-fs-data.sh",
                    f"#!/system/bin/sh\nmkdir -p {marker}\ncat /proc/sys/kernel/random/boot_id >{marker}/post\n",
                )
                f.writestr(
                    "service.sh",
                    f'#!/system/bin/sh\ntest "$(cat {marker}/post)" = "$(cat /proc/sys/kernel/random/boot_id)" || exit 8\necho $$ >{marker}/pid\nwhile :; do sleep 5; done\n',
                )
                f.writestr(
                    "boot-completed.sh",
                    f"#!/system/bin/sh\ncat /proc/sys/kernel/random/boot_id >{marker}/completed\n",
                )
            r["fixture_sha256"] = sha256(z)
            a.push(z, "/data/local/tmp/ksu-audit-lifetime.zip")
            a.su("/data/adb/ksud module install /data/local/tmp/ksu-audit-lifetime.zip")
            a.su("rm /data/local/tmp/ksu-audit-lifetime.zip")
        for cycle in range(3):
            m.stop(index)
            a = m.start(index)
            assert wait_hardening(m, index, "mumu-pro-1.9.2-arm64")["verified"]
            boot = a.su("cat /proc/sys/kernel/random/boot_id")
            time.sleep(3)
            assert a.su("cat " + marker + "/post") == boot
            assert a.su("cat " + marker + "/completed") == boot
            alive = a.su(f'p=$(cat {marker}/pid); kill -0 "$p"; cat /proc/$p/cgroup')
            root = verify(m, index, root=True)
            sus = verify_susfs(m, index)
            assert root["persistent_install_ready"] and sus["verified"]
            r["cases"]["cold_boot_" + str(cycle)] = {
                "boot_id": boot,
                "service_cgroup": alive,
                "root_ready": True,
                "susfs_ready": True,
                "shell_adb_only": a.su("/data/adb/ksud feature get 6"),
            }
            save()
        a.su(f"/data/adb/ksud module uninstall {ident}")
        m.stop(index)
        a = m.start(index)
        assert wait_hardening(m, index, "mumu-pro-1.9.2-arm64")["verified"]
        assert not a.su(f"if [ -d /data/adb/modules/{ident} ]; then echo remains; fi")
        a.su("rm -rf " + marker)
        r["cases"]["fixture_removal"] = True
        # MuMu's own host API, not adb install, exercises its Android platform bridge.
        r["cases"]["native_apk_install"] = m.call(
            "control",
            str(index),
            "--action",
            "install_apk",
            "--path",
            str((ROOT / "out/guest-tests/android/probe.apk").resolve()),
        )
        for i in range(30):
            if a.shell("pm path io.github.kernelsuemulator.probe", check=False):
                break
            time.sleep(1)
        assert a.shell(
            "pm path io.github.kernelsuemulator.probe", check=False
        ).startswith("package:")
        r["cases"]["native_apk_present"] = True
        r["cases"]["system_profile"] = json.loads(
            a.su("/data/adb/ksud profile get android")
        )
        assert not r["cases"]["system_profile"]["allow_su"]
        a.call("uninstall", "io.github.kernelsuemulator.probe")
        a.su(
            "/data/adb/ksud feature set 6 "
            + str(original_shell)
            + "; /data/adb/ksud feature save"
        )
        r["passed"] = True
    except Exception as e:
        r.update(passed=False, error=str(e))
        raise
    finally:
        save()
        print(output)
        try:
            a = m.connect(index)
            a.su(
                "/data/adb/ksud feature set 6 "
                + str(original_shell)
                + "; /data/adb/ksud feature save",
                check=False,
            )
            a.call("uninstall", "io.github.kernelsuemulator.probe", check=False)
        except Error:
            pass


if __name__ == "__main__":
    main()
