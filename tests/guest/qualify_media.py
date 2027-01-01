"""Generate an original clip, exercise MuMu's video service, remove all payloads."""
from __future__ import annotations

import argparse
import json
import shlex
import sys
import tempfile
import uuid
import zipfile
from pathlib import Path

from android_sdk import sdk_package

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from ksu_emulator.common import Error, run, sha256
from ksu_emulator.mumu import MuMu


def qualify(instance: int, codec: str = "c2.android.avc.decoder", encoder: str = "libx264",
            size: str = "1168x544", repeats: int = 1, list_codecs: bool = False) -> dict:
    api = sdk_package("platform") / "android.jar"
    d8 = sdk_package("build-tools") / "d8"
    adb = MuMu().connect(instance)
    boot = adb.shell("cat /proc/sys/kernel/random/boot_id")
    artifacts = adb.su("sha256sum /system/etc/ksu-emulator/kernelsu.ko /data/adb/modules/mumu_susfs/susfs_guard_lkm.ko")
    stage = "/data/local/tmp/ksu-codec-" + uuid.uuid4().hex
    records = []
    with tempfile.TemporaryDirectory(prefix="ksu-codec-") as temp:
        work = Path(temp)
        classes, dex = work / "classes", work / "dex"
        classes.mkdir(); dex.mkdir()
        run(["javac", "-source", "8", "-target", "8", "-bootclasspath", api,
             "-d", classes, ROOT / "tests/guest/CodecProbe.java"])
        run([d8, "--lib", api, "--min-api", "26", "--output", dex, *classes.glob("*.class")])
        jar = work / "probe.jar"
        with zipfile.ZipFile(jar, "w") as archive:
            archive.write(dex / "classes.dex", "classes.dex")
        clip = work / "clip.mp4"
        if not list_codecs:
            run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", f"testsrc2=size={size}:rate=30",
                 "-t", "2", "-c:v", encoder, "-pix_fmt", "yuv420p", "-an", "-y", clip], timeout=60)
        adb.shell("mkdir -m 0700 " + stage)
        try:
            adb.push(jar, stage + "/probe.jar")
            if not list_codecs:
                adb.push(clip, stage + "/clip.mp4")
            adb.shell("chmod 0444 " + stage + "/probe.jar")
            if list_codecs:
                text = adb.shell("CLASSPATH=" + stage + "/probe.jar app_process /system/bin CodecProbe --list")
                rows = [line[11:] for line in text.splitlines() if line.startswith("CODEC_LIST=")]
                if len(rows) != 1:
                    raise Error("Codec enumeration did not return one report")
                return {"instance": instance, "boot_id": boot, "artifacts": artifacts,
                        "codecs": json.loads(rows[0]), "behavior_tested": False,
                        "note": "Manufacturer declarations; decode each selected codec separately"}
            for _ in range(repeats):
                result = adb.shell("CLASSPATH=" + stage + "/probe.jar app_process /system/bin CodecProbe " +
                                   stage + "/clip.mp4 " + shlex.quote(codec) + " 60", timeout=40, check=False)
                reports = [line[12:] for line in result.splitlines() if line.startswith("CODEC_PROBE=")]
                if len(reports) != 1:
                    raise Error("Codec probe did not return one report: " + result[-1600:])
                records.append(json.loads(reports[0]))
        finally:
            adb.shell("rm -rf " + stage, check=False)
    same_boot = adb.shell("cat /proc/sys/kernel/random/boot_id") == boot
    enforcing = adb.su("cat /sys/fs/selinux/enforce") == "1"
    return {"instance": instance, "boot_id": boot, "same_boot": same_boot, "enforcing": enforcing,
            "passed": same_boot and enforcing and all(item["passed"] for item in records), "runs": records,
            "artifacts": artifacts, "probe_source_sha256": sha256(ROOT / "tests/guest/CodecProbe.java")}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance", type=int, required=True)
    parser.add_argument("--codec", default="c2.android.avc.decoder")
    parser.add_argument("--encoder", default="libx264")
    parser.add_argument("--size", default="1168x544")
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--list-codecs", action="store_true", help="List codec declarations without claiming decode support")
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    report = qualify(args.instance, args.codec, args.encoder, args.size, args.repeats, args.list_codecs)
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if args.list_codecs or report["passed"] else 1)
