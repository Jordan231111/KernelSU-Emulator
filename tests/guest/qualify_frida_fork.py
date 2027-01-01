#!/usr/bin/env python3
"""Stress queued Java RPC replies racing fork/exec in the owned diagnostic app."""
import argparse
import json
import re
import shlex
import subprocess
import sys
import time
import uuid
from pathlib import Path

import frida

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from ksu_emulator.common import ROOT, Error, save_json, sha256
from ksu_emulator.mumu import MuMu
from frida_context import context
from qualify_frida import bounded

PACKAGE = "io.github.kernelsuemulator.probe"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance", required=True, type=int)
    parser.add_argument("--cycles", type=int, default=10, help="Per runtime and Shell setting")
    parser.add_argument("--runtime", choices=("all", "qjs", "v8"), default="all")
    parser.add_argument("--shell-mode", type=int, choices=(0, 1))
    parser.add_argument("--overlap-fork-rpc", action="store_true")
    args = parser.parse_args()
    if args.cycles < 1:
        parser.error("cycles must be positive")
    adb = MuMu().connect(args.instance)
    installed = adb.shell("pm path " + PACKAGE)
    if not installed.startswith("package:/") or len(installed.splitlines()) != 1:
        raise Error("Install the owned diagnostic app first")
    if adb.su("sha256sum " + shlex.quote(installed[8:])).split()[0] != sha256(ROOT / "out/guest-tests/android/probe.apk"):
        raise Error("Unexpected diagnostic APK")
    if not adb.su("pidof uf-server", check=False):
        raise Error("Start the matching server before testing fork recovery")
    adb.shell("am start -W -n " + PACKAGE + "/.ProbeActivity")
    session = bounded(frida.get_device(adb.serial, timeout=5).attach, int(adb.shell("pidof " + PACKAGE)))
    bounded(session.detach)
    original = re.search(r"^Value: ([01])$", adb.su("/data/adb/ksud feature get 6"), re.M).group(1)
    out = ROOT / "out/audit" / ("frida-fork-" + uuid.uuid4().hex[:12])
    out.mkdir(parents=True)
    report = {"context": context(adb), "cases": [], "passed": False,
              "overlapping_rpc": args.overlap_fork_rpc}
    try:
        for mode in ((1, 0) if args.shell_mode is None else (args.shell_mode,)):
            adb.su(f"/data/adb/ksud feature set 6 {mode}; /data/adb/ksud feature save")
            for runtime in (("qjs", "v8") if args.runtime == "all" else (args.runtime,)):
                for cycle in range(args.cycles):
                    adb.shell("am force-stop " + PACKAGE)
                    adb.shell("am start -W -n " + PACKAGE + "/.ProbeActivity")
                    # Let the independent SIGSYS canary finish before gating.
                    time.sleep(1)
                    key = f"shell-{mode}-{runtime}-{cycle}"
                    source = out / (key + ".json")
                    command = [sys.executable, str(Path(__file__).with_name("qualify_frida_extra.py")),
                               "--instance", str(args.instance), "--package", PACKAGE,
                               "--case", "child_gating", "--runtime", runtime, "--output", str(source)]
                    if args.overlap_fork_rpc:
                        command.append("--overlap-fork-rpc")
                    with (out / (key + ".log")).open("w") as log:
                        try:
                            code = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=120).returncode
                        except subprocess.TimeoutExpired:
                            code = 124
                    observed = json.loads(source.read_text()) if source.exists() else None
                    row = {"key": key, "exit": code, "passed": code == 0 and bool(observed and observed.get("passed")),
                           "observed": observed}
                    report["cases"].append(row)
                    save_json(out / "results.json", report)
                    print("PASS" if row["passed"] else "FAIL", key, flush=True)
        report["passed"] = all(row["passed"] for row in report["cases"])
    finally:
        adb.shell("am force-stop " + PACKAGE)
        adb.su(f"/data/adb/ksud feature set 6 {original}; /data/adb/ksud feature save")
        save_json(out / "results.json", report)
        print(out / "results.json")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
