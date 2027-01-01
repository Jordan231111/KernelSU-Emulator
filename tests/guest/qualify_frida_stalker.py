#!/usr/bin/env python3
"""All-thread discovery and blocking-syscall teardown in the owned ARM64 app."""
import argparse
import json
import re
import shlex
import sys
import time
import uuid
from pathlib import Path

import frida
from frida_tools.discoverer import Discoverer

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from ksu_emulator.common import ROOT, Error, save_json, sha256
from ksu_emulator.mumu import MuMu
from frida_context import context
from qualify_frida import bounded, wait_for

PACKAGE = "io.github.kernelsuemulator.probe"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance", type=int, required=True)
    parser.add_argument("--shell-mode", type=int, choices=(0, 1), required=True)
    parser.add_argument("--cycles", type=int, default=5)
    args = parser.parse_args()
    adb = MuMu().connect(args.instance)
    installed = adb.shell("pm path " + PACKAGE)
    if not installed.startswith("package:/") or len(installed.splitlines()) != 1:
        raise Error("Install the owned diagnostic APK first")
    if adb.su("sha256sum " + shlex.quote(installed[8:])).split()[0] != sha256(ROOT / "out/guest-tests/android/probe.apk"):
        raise Error("Unexpected diagnostic app")
    original = re.search(r"^Value: ([01])$", adb.su("/data/adb/ksud feature get 6"), re.M).group(1)
    adb.su(f"/data/adb/ksud feature set 6 {args.shell_mode}; /data/adb/ksud feature save")
    library = ROOT / "out/guest-tests/native/libstalker_blocking_probe.so"
    remote = "/data/local/tmp/ksu-stalker-" + uuid.uuid4().hex + ".so"
    output = ROOT / "out/audit" / ("frida-stalker-" + uuid.uuid4().hex + ".json")
    report = {"instance": args.instance, "context": context(adb), "library_sha256": sha256(library),
              "passed": False, "cases": []}
    device = frida.get_device(adb.serial, timeout=5)

    def launch():
        adb.shell("am force-stop " + PACKAGE)
        adb.shell("am start -W -n " + PACKAGE + "/.ProbeActivity")
        time.sleep(2)
        return int(adb.shell("pidof " + PACKAGE))

    try:
        adb.push(library, remote)
        adb.su("chmod 644 " + remote + "; chcon u:object_r:frida_file:s0 " + remote)
        for runtime in ("qjs", "v8"):
            pid = launch()
            session = bounded(device.attach, pid)
            controller = bounded(session.create_script, """
                const lib=Module.load(REMOTE);
                const fn=(name,ret,args=[])=>new NativeFunction(lib.getExportByName('ksu_wait_'+name),ret,args);
                const start=fn('start','int',['int']), tid=fn('tid','int'), done=fn('done','int');
                const release=fn('release','int'), join=fn('join','pointer');
                rpc.exports={start(mode){return start(mode);},tid(){return tid();},done(){return done();},
                  release(){return release();},join(){const p=join();return p.isNull()?null:JSON.parse(p.readUtf8String());}};
            """.replace("REMOTE", json.dumps(remote)), runtime=runtime)
            bounded(controller.load)
            rpc = controller.exports_sync
            for traced in (False, True):
                for kind, name in enumerate(("pipe_read", "futex_wait", "epoll_wait")):
                    assert bounded(rpc.start, kind) == 0
                    tid = wait_for(lambda: bounded(rpc.tid))
                    time.sleep(0.25)
                    assert bounded(rpc.done) == 0
                    row = {"runtime": runtime, "kind": name, "traced": traced, "tid": tid,
                           "wait_channel": adb.su(f"cat /proc/{pid}/task/{tid}/wchan")}
                    if traced:
                        trace = bounded(session.create_script, """
                            rpc.exports={start(tid){globalThis.tid=tid;Stalker.follow(tid,{events:{call:true}});},
                              stop(){Stalker.unfollow(globalThis.tid);Stalker.flush();}};
                        """, runtime=runtime)
                        bounded(trace.load); bounded(trace.exports_sync.start, tid)
                        time.sleep(0.25)
                        row["returned_during_follow"] = bool(bounded(rpc.done))
                        bounded(trace.exports_sync.stop)
                        started = time.monotonic()
                        bounded(trace.unload, timeout=10)
                        row["unload_seconds"] = time.monotonic() - started
                        # Restartable read/futex waits must still be blocked.
                        # epoll_pwait may return EINTR from a ptrace SIGSTOP even
                        # during follow, independently of this teardown adapter.
                        row["still_blocked_after_unload"] = bounded(rpc.done) == 0
                        if kind != 2:
                            assert row["still_blocked_after_unload"]
                    if not bounded(rpc.done):
                        assert bounded(rpc.release) == 1
                    wait_for(lambda: bounded(rpc.done))
                    value = bounded(rpc.join)
                    if traced and kind == 2 and value["result"] == -4:
                        row["platform_behavior"] = "epoll_pwait returned EINTR across ptrace; callers must retry"
                    else:
                        assert value["result"] == (0 if kind == 1 else 1), value
                    assert value["corrupt"] == 0 and value["nzcv"] == 0x60000000, value
                    if kind == 0:
                        assert value["byte"] == ord("Q"), value
                    if kind == 2 and value["result"] == 1:
                        assert value["event"] == 0x5a7, value
                    row["result"] = value; row["passed"] = True
                    report["cases"].append(row); save_json(output, report)
                    print("PASS", runtime, name, "traced" if traced else "baseline", flush=True)
            bounded(controller.unload); bounded(session.detach)
            for cycle in range(args.cycles):
                pid = launch()
                session = bounded(device.attach, pid)
                script = bounded(session.create_script, Discoverer(None)._create_discover_script(), runtime=runtime)
                bounded(script.load); bounded(script.exports_sync.start)
                time.sleep(0.5)
                values = bounded(script.exports_sync.stop)
                started = time.monotonic(); bounded(script.unload, timeout=10)
                seconds = time.monotonic() - started
                bounded(session.detach)
                assert int(adb.shell("pidof " + PACKAGE)) == pid and len(values["targets"]) > 10
                time.sleep(0.5)
                app = json.loads(adb.su("cat /data/user/0/" + PACKAGE + "/files/report.json"))
                assert app["uiTicks"] > 2 and app["control"]["seccomp"] == 2
                report["cases"].append({"kind": "all_thread_discovery", "runtime": runtime, "cycle": cycle,
                                        "targets": len(values["targets"]), "unload_seconds": seconds,
                                        "app_alive": True, "passed": True})
                save_json(output, report); print("PASS", runtime, "all threads", cycle, flush=True)
        assert adb.su("cat /sys/fs/selinux/enforce") == "1"
        report["passed"] = True
    except Exception as exc:
        report["error"] = str(exc)
        raise
    finally:
        adb.shell("am force-stop " + PACKAGE)
        adb.su("rm -f " + remote)
        adb.su(f"/data/adb/ksud feature set 6 {original}; /data/adb/ksud feature save")
        save_json(output, report); print(output)


if __name__ == "__main__":
    main()
