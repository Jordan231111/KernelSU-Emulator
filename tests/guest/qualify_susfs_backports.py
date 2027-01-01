#!/usr/bin/env python3
"""Controlled regressions for the 4.19 adaptations of newer SUSFS changes."""
import argparse
import json
import re
import shlex
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from ksu_emulator.common import ROOT, Error, save_json, sha256
from ksu_emulator.mumu import MuMu


def fields(text):
    return dict(re.findall(r"([a-z_]+)=(-?[0-9a-f]+)", text))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance", type=int, required=True)
    args = parser.parse_args()
    mumu = MuMu()
    adb = mumu.connect(args.instance)
    if "uid:19999" in adb.shell("pm list packages -U"):
        raise Error("Diagnostic UID is occupied")
    assert adb.su("cat /sys/fs/selinux/enforce") == "1"
    base = "/data/local/tmp/ksu-backports-" + uuid.uuid4().hex[:10]
    cli = "/data/adb/modules/mumu_susfs/ksu_susfs"
    output = ROOT / "out/audit" / (base.rsplit("/", 1)[-1] + ".json")
    report = {"instance": args.instance, "boot_id": adb.su("cat /proc/sys/kernel/random/boot_id"),
              "artifacts": adb.su("sha256sum /system/etc/ksu-emulator/kernelsu.ko /data/adb/modules/mumu_susfs/susfs_guard_lkm.ko"),
              "probe_sha256": sha256(ROOT / "out/guest-tests/native/surfaces_probe"), "cases": {}, "passed": False}
    report["pagemap_probe_sha256"] = sha256(ROOT / "out/guest-tests/native/pagemap_probe")

    def case(name, expected, observed, passed):
        report["cases"][name] = {"expected": expected, "observed": observed, "passed": passed}
        print("PASS" if passed else "FAIL", name, flush=True)
        save_json(output, report)

    def tool(*arguments):
        return adb.su(" ".join(shlex.quote(a) for a in (cli, *arguments)))

    try:
        adb.shell("mkdir -m 0755 " + base)
        adb.push(ROOT / "out/guest-tests/native/surfaces_probe", base + "/probe")
        adb.push(ROOT / "out/guest-tests/native/pagemap_probe", base + "/pagemap")
        adb.su(f"chmod 755 {base}/probe; chcon u:object_r:system_file:s0 {base} {base}/probe; "
               f"mkdir {base}/rw {base}/ro {base}/fs; chmod 555 {base}/rw; "
               f"echo owned > {base}/rw/hidden; chmod 644 {base}/rw/hidden; chcon -R u:object_r:system_file:s0 {base}")
        adb.su(f"chmod 755 {base}/pagemap; dd if=/dev/zero of={base}/mapped bs=4096 count=1 2>/dev/null; chmod 644 {base}/mapped; chcon u:object_r:system_file:s0 {base}/mapped")
        tool("add_sus_map", base + "/mapped")
        pagemap_app = adb.su(f"{base}/pagemap app {base}/mapped")
        pagemap_root = adb.su(f"{base}/pagemap root {base}/mapped")
        case("pagemap_mixed_vmas", "Hidden file entries are zero; both adjacent anonymous VMAs remain present; read length and EINVAL remain correct",
             {"app": pagemap_app, "root": pagemap_root},
             all(value in pagemap_app for value in ("bytes=24 expected_bytes=24", "left_present=1 right_present=1", "hidden_nonzero=0", "unaligned_errno=22"))
             and "hidden_nonzero=1" in pagemap_root)
        adb.su(f"echo 'del {base}/mapped' > /proc/susfs_map")
        # Exercise the distinct hugetlb callback and a read crossing three PMD
        # chunks. Reserve only one diagnostic huge page and restore the pool.
        huge_pool = adb.su("cat /proc/sys/vm/nr_hugepages")
        huge_path = base + "/huge/mapped"
        try:
            adb.su(f"mkdir {base}/huge; echo {max(1, int(huge_pool))} > /proc/sys/vm/nr_hugepages")
            assert int(adb.su("cat /proc/sys/vm/nr_hugepages")) >= 1, "No diagnostic huge page available"
            adb.su(f"set -e; mount -t hugetlbfs -o pagesize=2M,mode=755,context=u:object_r:system_file:s0,fscontext=u:object_r:tmpfs:s0 hugetlbfs {base}/huge; "
                   f"truncate -s 2097152 {huge_path}; chmod 644 {huge_path}; chcon u:object_r:system_file:s0 {huge_path}")
            tool("add_sus_map", huge_path)
            huge_app = adb.su(f"{base}/pagemap app {huge_path} huge")
            huge_root = adb.su(f"{base}/pagemap root {huge_path} huge")
            case("pagemap_hugetlb", "All 512 hidden huge-page entries are zero, visible neighbors and root output remain intact",
                 {"app": huge_app, "root": huge_root, "original_hugepage_pool": huge_pool},
                 all(value in huge_app for value in ("bytes=4112 expected_bytes=4112", "left_present=1 right_present=1",
                                                     "hidden_pages=512 hidden_nonzero=0", "unaligned_errno=22"))
                 and "hidden_nonzero=512" in huge_root)
        finally:
            adb.su(f"echo 'del {huge_path}' > /proc/susfs_map", check=False)
            adb.su(f"umount {base}/huge", check=False)
            adb.su(f"echo {int(huge_pool)} > /proc/sys/vm/nr_hugepages")
        # Same normalized name, new inode: only the newest path registration owns a rule.
        target = base + "/rw/hidden"
        tool("add_sus_path", target)
        adb.su(f"mv {target} {base}/rw/retired; echo new > {target}; chmod 644 {target}; chcon u:object_r:system_file:s0 {target}")
        tool("add_sus_path", target)
        before = adb.su(f"{base}/probe app path {target}")
        retired = adb.su(f"{base}/probe app path {base}/rw/retired")
        case("same_path_replacement", "New inode hidden; retired inode is an ordinary non-directory", {"new": before, "retired": retired},
             fields(before).get("stat_slash_errno") == "2" and fields(retired).get("stat_slash_errno") == "20")
        absent = adb.su(f"{base}/probe app path {base}/rw/absent")
        errors = ["stat_slash_errno", "stat_child_errno", "open_directory_errno", "open_excl_errno", "mkdir_errno", "unlink_slash_errno", "rename_slash_errno", "link_slash_errno", "open_creat_read_errno"]
        errors += [name + "_child_errno" for name in ("access", "readlink", "statfs", "chmod", "chown", "utimens", "truncate", "chdir", "execve", "execveat")]
        case("hidden_path_errno_rw", "Hidden file and absent sibling have the same errors in a non-writable parent", {"hidden": before, "absent": absent},
             all(fields(before).get(k) == fields(absent).get(k) for k in errors))
        adb.su(f"mount -t tmpfs -o size=8m,mode=755 tmpfs {base}/ro; echo file > {base}/ro/hidden; "
               f"chmod 644 {base}/ro/hidden; chcon -R u:object_r:system_file:s0 {base}/ro")
        tool("add_sus_path", base + "/ro/hidden")
        adb.su(f"mount -o remount,ro {base}/ro")
        hidden_ro = adb.su(f"{base}/probe app path {base}/ro/hidden")
        absent_ro = adb.su(f"{base}/probe app path {base}/ro/absent")
        case("hidden_path_errno_ro", "Read-only hidden creates match absent creates; metadata remains ENOENT", {"hidden": hidden_ro, "absent": absent_ro},
             all(fields(hidden_ro).get(k) == fields(absent_ro).get(k) for k in errors))
        # These are module-owned nodes, not arbitrary installed-app paths.
        proc_hidden = adb.su(f"{base}/probe app path /proc/susfs_path")
        proc_absent = adb.su(f"{base}/probe app path /proc/ksu_absent_{uuid.uuid4().hex}")
        case("hidden_procfs_create_errno", "Module control node create errors match an absent procfs name", {"hidden": proc_hidden, "absent": proc_absent},
             all(fields(proc_hidden).get(k) == fields(proc_absent).get(k) for k in ("mkdir_errno", "open_excl_errno", "open_creat_read_errno")))
        adb.su(f"mkdir {base}/writable; chmod 777 {base}/writable; echo protected > {base}/writable/hidden; "
               f"echo control > {base}/writable/control; chmod 666 {base}/writable/hidden {base}/writable/control; "
               f"chcon -R u:object_r:app_data_file:s0 {base}/writable")
        control = adb.su(f"{base}/probe app mutate {base}/writable/control")
        assert fields(control).get("unlink_errno") == "0", "SELinux/DAC blocked the writable-directory control: " + control
        tool("add_sus_path", base + "/writable/hidden")
        mutations = adb.su(f"{base}/probe app mutate {base}/writable/hidden")
        retained = adb.su(f"cat {base}/writable/hidden; stat -c %a {base}/writable/hidden")
        case("hidden_metadata_operations", "Inline lookup plus LSM hooks prevent hidden unlink/rename/link/chmod and preserve content/mode",
             {"unhidden_control": control, "operations": mutations, "root_view": retained}, all(fields(mutations).get(k + "_errno") == "2" for k in ("unlink", "rename", "link", "chmod")) and retained == "protected\n666")
        # The FD is opened while root, the rule is installed, then the process
        # adopts a real untrusted_app SELinux domain and non-root credentials.
        adb.su(f"echo held > {base}/held; chmod 644 {base}/held; chcon u:object_r:system_file:s0 {base}/held")
        held = adb.su(f"{base}/probe app held {base}/held main")
        case("held_fd_metadata", "Hidden inherited FD has no proc symlink or fstat metadata, even with comm=main", held,
             fields(held).get("readlink_errno") == "2" and fields(held).get("fstat_errno") == "2")
        adb.su(f"echo 'del {base}/held' > /proc/susfs_path")
        root = adb.su(f"{base}/probe root held {base}/held")
        case("root_fd_view", "Root retains the real FD view", root,
             fields(root).get("readlink_errno") == "0" and fields(root).get("fstat_errno") == "0")
        adb.su(f"echo 'del {base}/held' > /proc/susfs_path")
        # statfs snapshots are explicit per-inode rules, not global filesystem spoofing.
        adb.su(f"mount -t tmpfs -o size=16m,mode=755 tmpfs {base}/fs; echo sample > {base}/fs/sample; "
               f"chmod 644 {base}/fs/sample; chcon -R u:object_r:system_file:s0 {base}/fs")
        initial = adb.su(f"{base}/probe root fs {base}/fs/sample")
        adb.su(f"set -e; echo 'add_sus_kstat {base}/fs/sample' > /proc/susfs_kstat; dd if=/dev/zero of={base}/fs/growth bs=1048576 count=2 2>/dev/null")
        app_fs = adb.su(f"{base}/probe app fs {base}/fs/sample")
        root_fs = adb.su(f"{base}/probe root fs {base}/fs/sample")
        case("statfs_snapshot", "Configured app statfs stays at its snapshot while root observes allocation", {"before": initial, "app": app_fs, "root": root_fs},
             fields(initial).get("bfree") == fields(app_fs).get("bfree") and fields(root_fs).get("bfree") != fields(initial).get("bfree"))
        adb.su(f"echo 'del {base}/fs/sample' > /proc/susfs_kstat")
        capacity = adb.su(f"set -e; mkdir {base}/rules; i=0; while [ $i -lt 256 ]; do "
                          f"echo $i > {base}/rules/$i; echo \"add_sus_kstat {base}/rules/$i\" > /proc/susfs_kstat; i=$((i+1)); done; "
                          f"echo registered=$i; i=0; while [ $i -lt 256 ]; do echo \"del {base}/rules/$i\" > /proc/susfs_kstat; i=$((i+1)); done; echo removed=$i")
        case("kstat_capacity", "All 256 hashed rule slots can be registered and removed", capacity, "registered=256" in capacity and "removed=256" in capacity)
        marker = "ksu_shutdown_" + uuid.uuid4().hex
        adb.su(f"echo {marker} > /dev/kmsg; mkdir {base}/teardown")
        teardown = adb.su(f"set -e; i=0; while [ $i -lt 100 ]; do mount -t tmpfs -o size=1m tmpfs {base}/teardown; "
                          f"echo file > {base}/teardown/file; {cli} add_sus_path {base}/teardown/file >/dev/null; "
                          f"umount {base}/teardown; i=$((i+1)); done; echo unmounted=$i; cat /proc/susfs_path")
        messages = adb.su("dmesg")
        tail = messages.rsplit(marker, 1)[-1]
        warnings = [line for line in tail.splitlines() if re.search(r"Busy inodes|BUG:|WARNING:|Oops:|panic|sleeping function", line)]
        case("registered_inode_unmount", "100 unmounts release registered inodes without explicit clear, stale rules or kernel warnings",
             {"summary": teardown, "warnings": warnings}, "unmounted=100" in teardown and base + "/teardown/file" not in teardown and not warnings)
        report["passed"] = all(x["passed"] for x in report["cases"].values())
        if not report["passed"]:
            raise Error("A newer SUSFS regression case failed")
    except Exception as exc:
        report["error"] = str(exc)
        raise
    finally:
        save_json(output, report)
        for path in (base + "/rw/hidden", base + "/ro/hidden", base + "/held", base + "/writable/hidden"):
            adb.su("echo " + shlex.quote("del " + path) + " > /proc/susfs_path", check=False)
        adb.su(f"echo 'del {base}/mapped' > /proc/susfs_map", check=False)
        adb.su(f"umount {base}/ro 2>/dev/null; umount {base}/fs 2>/dev/null; umount {base}/teardown 2>/dev/null; rm -rf {base}", check=False)
        print(output)


if __name__ == "__main__":
    main()
