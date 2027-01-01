#!/usr/bin/env python3
"""Companion CLI workflows on the repository's owned diagnostic app only."""
import argparse
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import socket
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
from qualify_frida_cli import Terminal

PACKAGE = "io.github.kernelsuemulator.probe"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance", type=int, required=True)
    parser.add_argument("--shell-mode", type=int, choices=(0, 1), required=True)
    args = parser.parse_args()
    adb = MuMu().connect(args.instance)
    installed = adb.shell("pm path " + PACKAGE)
    if not installed.startswith("package:/") or len(installed.splitlines()) != 1:
        raise Error("Install the owned diagnostic APK first")
    if adb.su("sha256sum " + shlex.quote(installed[8:])).split()[0] != sha256(ROOT / "out/guest-tests/android/probe.apk"):
        raise Error("The installed diagnostic APK differs from this checkout's built fixture")
    original = re.search(r"^Value: ([01])$", adb.su("/data/adb/ksud feature get 6"), re.M).group(1)
    out = ROOT / "out/audit" / ("frida-commands-" + uuid.uuid4().hex[:12])
    out.mkdir(parents=True)
    adb.su(f"/data/adb/ksud feature set 6 {args.shell_mode}; /data/adb/ksud feature save")
    report = {"instance": args.instance, "context": context(adb), "cases": {}}
    pid = None

    def start():
        nonlocal pid
        adb.shell("am force-stop " + PACKAGE)
        adb.shell("am start -W -n " + PACKAGE + "/.ProbeActivity")
        time.sleep(1)
        pid = int(adb.shell("pidof " + PACKAGE))
        return pid

    def command(name, argv, *, timeout=45):
        result = subprocess.run(argv, capture_output=True, timeout=timeout)
        text = (result.stdout + result.stderr).decode(errors="replace")
        (out / (name + ".log")).write_text(text)
        if result.returncode:
            raise Error(f"{name} exited {result.returncode}: {text[-2000:]}")
        return text

    def case(name, function, *, support="supported"):
        print("START", name, flush=True)
        try:
            value = function()
            report["cases"][name] = {"status": "passed", "support": support, "observed": value}
        except Exception as exc:
            report["cases"][name] = {"status": "failed", "support": support,
                                      "error": str(exc), "exception": type(exc).__name__}
        save_json(out / "results.json", report)
        print(report["cases"][name]["status"].upper(), name, flush=True)

    def repl_files():
        start()
        agent = out / "owned.js"
        agent.write_text("console.log('KSU_OWNED_NATIVE:'+Process.arch); Java.perform(()=>console.log('KSU_OWNED_JAVA:'+Java.use('android.os.Process').myUid()));\n")
        text = command("repl-files", ["frida", "-D", adb.serial, "-N", PACKAGE, "--runtime=qjs", "-q", "-t", "2",
                        "-l", str(ROOT / "scripts/frida-android-init.js"), "-l", str(agent)])
        assert "KSU_OWNED_NATIVE:arm64" in text and "KSU_OWNED_JAVA:" in text
        return {"script_sha256": sha256(agent), "native_and_java_markers": True}

    def discover():
        start()
        terminal = Terminal(["frida-discover", "-D", adb.serial, "-p", str(pid)], out, out / "discover.log")
        try:
            terminal.wait_text(r"Tracing|sampling|Discover|instrument", timeout=30)
            time.sleep(5)
            os.write(terminal.master, b"\n")
            terminal.process.wait(timeout=20)
        finally:
            ended = terminal.close()
        text = (out / "discover.log").read_text()
        assert not ended["forced_termination"] and re.search(r"Calls\s+Function", text)
        assert len(re.findall(r"\n\s+\d+\s+\S+", text)) > 10, text[-1000:]
        return ended

    def compile_and_watch():
        start()
        source, compiled = out / "watch.js", out / "watch-agent.js"
        source.write_text("rpc.exports={value(){return 41;}};\n")
        command("compile", ["frida-compile", str(source), "-o", str(compiled), "-T", "none", "-c"])
        device = frida.get_device(adb.serial, timeout=5)
        session = bounded(device.attach, pid)
        script = bounded(session.create_script, compiled.read_text())
        try:
            bounded(script.load)
            assert bounded(script.exports_sync.value) == 41
            bounded(script.unload)
            terminal = Terminal(["frida-compile", str(source), "-o", str(compiled), "-T", "none", "-c", "-w"], out, out / "compile-watch.log")
            try:
                terminal.wait_text("Compiled", timeout=15)
                before = sha256(compiled)
                source.write_text("rpc.exports={value(){return 42;}};\n")
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline and sha256(compiled) == before:
                    time.sleep(0.2)
                assert sha256(compiled) != before, "Compiler watch did not publish a changed agent"
            finally:
                ended = terminal.close()
            script = bounded(session.create_script, compiled.read_text())
            bounded(script.load)
            value = bounded(script.exports_sync.value)
            assert value == 42, {"expected": 42, "observed": value}
            return {"first_value": 41, "recompiled_value": value, "compiler_stop": ended, "agent_sha256": sha256(compiled)}
        finally:
            bounded(script.unload)
            bounded(session.detach)

    def r2_remote():
        start()
        port = int(adb.call("forward", "tcp:0", "tcp:27042").stdout)
        try:
            text = command("r2-remote", ["r2", "-Q", "-c", ":i", f"frida://attach/remote/127.0.0.1:{port}/{pid}"])
            assert re.search(r"bits\s+64", text) and re.search(r"os\s+linux", text)
            assert re.search(r"modulebase\s+0x[0-9a-f]+", text)
            return {"pid": pid, "arm64_info": True}
        finally:
            adb.call("forward", "--remove", f"tcp:{port}")

    def dexdump():
        start()
        folder = out / "dexdump"
        command("dexdump", ["frida-dexdump", "-D", adb.serial, "-N", PACKAGE, "-o", str(folder)], timeout=120)
        dumps = list(folder.rglob("*.dex"))
        owned = []
        bt = subprocess.check_output([sys.executable, str(ROOT / "tests/guest/android_sdk.py"), "build-tools"], text=True).strip()
        for path in dumps:
            data = path.read_bytes()
            if b"Lio/github/kernelsuemulator/probe/ProbeActivity;" not in data:
                continue
            text = command("dexdump-parse-" + str(len(owned)), [bt + "/dexdump", "-f", str(path)], timeout=60)
            assert "ProbeActivity" in text and "RenderProbe" in text
            owned.append({"file": str(path.relative_to(out)), "sha256": sha256(path), "bytes": len(data), "sdk_parser_passed": True})
        assert owned, "No usable DEX containing the diagnostic app classes"
        return {"total_dex_files": len(dumps), "validated_owned_dex": owned,
                "other_dex": "Framework DEX output is counted; not used to claim app-workflow success"}

    def objection():
        start()
        text = command("objection", ["objection", "-S", adb.serial, "-n", PACKAGE, "run", "android hooking list activities"], timeout=90)
        assert PACKAGE + ".ProbeActivity" in text, text[-1800:]
        return {"owned_activity_listed": True}

    def portal_join():
        start()
        sockets = []
        for _ in range(2):
            item = socket.socket()
            item.bind(("127.0.0.1", 0))
            sockets.append(item)
        cluster_port, control_port = [s.getsockname()[1] for s in sockets]
        for item in sockets:
            item.close()
        token = secrets.token_urlsafe(24)
        service = frida.PortalService(frida.EndpointParameters(address="127.0.0.1", port=cluster_port, authentication=("token", token)),
                                     frida.EndpointParameters(address="127.0.0.1", port=control_port, authentication=("token", token)))
        joined = []
        service.on("node-joined", lambda *values: joined.append(str(values)))
        service.start()
        reverse = None
        try:
            reverse = int(adb.call("reverse", "tcp:0", f"tcp:{cluster_port}").stdout)
            text = command("portal-join", ["frida-join", "-D", adb.serial, "-p", str(pid), "--portal-location",
                            f"127.0.0.1:{reverse}", "--portal-token", token])
            deadline = time.monotonic() + 10
            while not joined and time.monotonic() < deadline:
                time.sleep(0.1)
            assert "Joined!" in text and joined
            processes = service.device.enumerate_processes()
            assert any(p.pid == pid for p in processes), processes
            return {"authenticated_loopback_portal": True, "pid": pid, "joined_events": len(joined)}
        finally:
            if reverse is not None:
                adb.call("reverse", "--remove", f"tcp:{reverse}", check=False)
            service.stop()

    def strace_limit():
        start()
        terminal = Terminal(["frida-strace", "-D", adb.serial, "-p", str(pid), "-i", "getpid"], out, out / "strace.log")
        try:
            time.sleep(6)
        finally:
            ended = terminal.close()
        text = (out / "strace.log").read_text()
        if re.search(r"not supported|unsupported|not available|Failed|Unable|Error|error", text):
            raise Error(text[-2200:])
        assert "getpid" in text and "=" in text, "No actual syscall events: " + text[-1200:]
        return ended

    def kill_owned():
        start()
        old = pid
        command("kill", ["frida-kill", "-D", adb.serial, str(old)])
        deadline = time.monotonic() + 5
        while str(old) in adb.shell("pidof " + PACKAGE, check=False).split() and time.monotonic() < deadline:
            time.sleep(0.2)
        assert str(old) not in adb.shell("pidof " + PACKAGE, check=False).split()
        start()
        return {"killed_pid": old, "restarted_pid": pid}

    try:
        start()
        case("device_enumeration", lambda: {"output": command("devices", ["frida-ls-devices"])})
        def applications():
            text = command("applications", ["frida-ps", "-D", adb.serial, "-a"])
            assert PACKAGE in text
            return {"owned_app_listed": True}
        case("application_enumeration", applications)
        case("documented_repl_files", repl_files)
        case("function_discovery", discover)
        case("compile_and_watch", compile_and_watch)
        case("r2frida_remote", r2_remote)
        case("dexdump_complete_workflow", dexdump)
        case("objection_activity_query", objection)
        case("authenticated_portal_join", portal_join)
        case("syscall_trace", strace_limit, support="kernel-dependent; historically unavailable on this target")
        case("kill_and_restart_owned_target", kill_owned)
    finally:
        adb.su(f"/data/adb/ksud feature set 6 {original}; /data/adb/ksud feature save")
        adb.shell("am force-stop " + PACKAGE)
        report["restored_shell_setting"] = original
        save_json(out / "results.json", report)
        print(out / "results.json")
    if any(row["status"] == "failed" for row in report["cases"].values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
