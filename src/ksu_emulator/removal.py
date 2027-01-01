"""Prepare and apply a fingerprint-checked stock restoration, without a data reset."""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import shutil
import struct
import uuid
from pathlib import Path

from .bundle import FILES
from .common import ROOT, PROFILE_ID, Error, load_profile, save_json, sha256
from .disk import Ext4Tools
from .hardening import specification as hardening_specification
from .install import boot_with_vendor_root
from .mumu import MuMu
from .offline import SystemVolume
from .probe import GUEST_FINGERPRINTS, probe
from .vendor import specification as vendor_specification

CONFIG_FILES = ("/data/adb/ksu/.allowlist", "/data/adb/ksu/.feature_config")
QUARANTINE = {
    "/data/adb/ksud": "ksud",
    "/data/adb/ksu/bin": "ksu-bin",
    "/data/adb/ksu/lib": "ksu-lib",
    "/data/adb/ksu-emulator": "ksu-emulator",
    "/data/adb/modules/mumu_susfs": "mumu_susfs",
    "/data/adb/modules_update/mumu_susfs": "mumu_susfs-update",
}


def partition_path(path: str) -> str:
    if path.startswith("/system/"):
        return path[len("/system"):]
    if path.startswith("/vendor/"):
        return path
    raise Error("Unexpected restoration target: " + path)


def removal_bundle(directory: Path, profile: dict) -> dict:
    """Old matching bundles are restoration evidence, not upgrade candidates.

    This deliberately does not relax normal install/build validation. Only a
    fixed known file set, real payload bytes and the same vendor ABI are accepted.
    """
    value = json.loads((directory / "manifest.json").read_text())
    if value.get("schema") != 1 or not isinstance(value.get("files"), dict):
        raise Error("Invalid core restoration bundle")
    required = {"kernelsu.ko", "ksud", "manager.apk", "boot.sh", "ksu-emulator.rc", "payload.sha256", "ksu-probe"}
    if not required <= value["files"].keys() <= FILES:
        raise Error("Core restoration bundle has unknown or missing files")
    if any(value.get("profile", {}).get(key) != profile[key] for key in GUEST_FINGERPRINTS):
        raise Error("Restoration bundle belongs to a different vendor kernel")
    for name, digest in value["files"].items():
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or sha256(directory / name) != digest:
            raise Error("Restoration bundle file changed: " + name)
    return value


def saved_config(adb, *, root=True):
    command = "; ".join(f"if [ -f {p} ]; then sha256sum {p}; fi" for p in CONFIG_FILES)
    return (adb.su(command) if root else adb.shell(command)).splitlines()


def decode_feature_preferences(data: bytes) -> dict[str, int]:
    """ksud feature.rs v1 stores unordered (u32 ID, u64 value) records.

    Its Rust HashMap iteration order can change the file hash on a save without
    changing any setting. Keep the original hash for integrity, and compare
    decoded values when qualifying a reinstall.
    """
    if not data:
        return {}
    if len(data) < 12:
        raise Error("Truncated retained feature configuration")
    magic, version, count = struct.unpack_from("<III", data)
    if magic != 0x7F4B5355 or version != 1 or count > 1024 or len(data) != 12 + count * 12:
        raise Error("Unsupported retained feature configuration format")
    result = {}
    for offset in range(12, len(data), 12):
        key, value = struct.unpack_from("<IQ", data, offset)
        if str(key) in result:
            raise Error("Ambiguous duplicate feature preference")
        result[str(key)] = value
    return result


def prepare_removal(mumu: MuMu, index: int, core_bundle: Path, *, stock_defaults=False,
                    profile_id=PROFILE_ID) -> dict:
    if not stock_defaults:
        raise Error("Stock restoration requires --stock-defaults: old installations did not record pre-hardening custom labels or the vendor receiver's previous state. This restores fingerprinted factory metadata and the receiver's manifest default, preserving userdata and KernelSU settings.")
    profile, hardening = hardening_specification(profile_id)
    _, vendor = vendor_specification(profile_id)
    spec = json.loads((ROOT / f"profiles/{profile_id}/restoration.json").read_text())
    mumu.validate_app(profile)
    core_bundle = core_bundle.expanduser().resolve()
    bundle = removal_bundle(core_bundle, profile)
    device = mumu.info(index)
    settings = mumu.settings(index)
    if settings.get("systemFilePermissionType") != 1 or settings.get("vmRootEnable") is not False:
        raise Error("Removal requires a private system disk and disabled vendor root")
    adb = mumu.connect(index)
    observed = probe(adb, root=True)
    if any(observed.get(key) != profile[key] for key in GUEST_FINGERPRINTS):
        raise Error("Running guest differs from the restoration profile")
    manager = adb.su("pm path " + profile["ksu_package"])
    if not manager.startswith("package:/") or len(manager.splitlines()) != 1:
        raise Error("Expected one installed Manager APK")
    manager_path = manager[len("package:"):]
    if adb.su("sha256sum " + shlex.quote(manager_path)).split()[0] != bundle["files"]["manager.apk"]:
        raise Error("Manager differs from the supplied restoration bundle; provide its matching bundle")
    configs = saved_config(adb)
    feature_preferences = decode_feature_preferences(
        adb.bytes("su -c 'if [ -f /data/adb/ksu/.feature_config ]; then cat /data/adb/ksu/.feature_config; fi'"))
    susfs_disabled = adb.su("if [ -f /data/adb/modules/mumu_susfs/disable ] || "
                            "[ -f /data/adb/modules_update/mumu_susfs/disable ]; then echo disabled; fi") == "disabled"
    prior_hardening = {}
    installed_state = adb.su("cat /system/etc/ksu-mumu-policy/state.json", check=False)
    if installed_state and hardening.get("upgrades"):
        from .hardening_upgrade import check_source, source_fingerprints, upgrade_description
        old = upgrade_description(hardening, profile_id)
        state = json.loads(installed_state)
        if state.get("recipe_sha256") in old["from_recipes"]:
            sums = adb.su("sha256sum " + " ".join(shlex.quote(p) for p in old["before_files"]))
            observed = {parts[1]: parts[0] for line in sums.splitlines() if len(parts := line.split()) == 2}
            check_source(old, state, observed, adb.su("cat /system/etc/ksu-mumu-policy/offline-labels.sha256"))
            prior_hardening = source_fingerprints(old, state["recipe_sha256"])
    stock_disk = mumu.resources / "system.qcow2"
    if stock_disk.stat().st_size != spec["stock_system_bytes"] or sha256(stock_disk) != spec["stock_system_sha256"]:
        raise Error("The installed MuMu stock system image is not the fingerprinted restoration source")
    directory = ROOT / ".work/removals" / uuid.uuid4().hex
    directory.mkdir(parents=True)
    plan_path = directory / "plan.json"
    plan = {"schema": 1, "instance": index, "profile": profile_id, "bundle_path": device["bundle_path"],
            "core_bundle": str(core_bundle), "stock_system_sha256": spec["stock_system_sha256"],
            "settings": settings, "preserved_config_hashes": configs, "stock_defaults": True,
            "feature_preferences": feature_preferences,
            "susfs_disabled": susfs_disabled,
            "expected_stock_selinux_mode": "Permissive",
            "manager_sha256": bundle["files"]["manager.apk"], "phase": "preparing", "operations": []}
    save_json(plan_path, plan)
    mumu.stop(index)
    disk = Path(device["bundle_path"]) / "system.qcow2"
    if disk.is_symlink() or not disk.is_file() or disk.stat().st_nlink != 1:
        raise Error("Expected an independent private system disk")
    plan["system_before_sha256"] = sha256(disk)
    tools = Ext4Tools()
    try:
        reference = SystemVolume(stock_disk, directory / "reference", tools)
        target = SystemVolume(disk, directory / "working", tools, writable=True)
        plan["working_filesystem_repaired"] = target.repaired
        # A path can have both a hardening edit and a later vendor-cleanup edit.
        expected = {}
        for item in [*hardening["files"], *hardening.get("binary_repairs", []), *vendor["files"]]:
            expected.setdefault(partition_path(item["path"]), set()).update((item["before_sha256"], item["after_sha256"]))
        expected[partition_path(hardening["policy_path"])] = {
            hardening["policy_before_sha256"], hardening["compiled_policy_sha256"],
            *hardening.get("equivalent_policy_sha256", []),
        }
        for path, allowed in prior_hardening.items():
            if partition_path(path) in expected:
                expected[partition_path(path)].update(allowed)
        for path, allowed in expected.items():
            before = target.digest(path)
            stock_hash = reference.digest(path)
            if before not in allowed or stock_hash not in allowed:
                raise Error("Unrecognized system edit; retained unchanged: " + path)
            target.restore(path, reference)
            plan["operations"].append({"path": path, "action": "restore_stock_file", "before": before, "after": stock_hash})
        for item in vendor["remove_files"]:
            path = item["path"]
            if reference.digest(path) != item["sha256"]:
                raise Error("Stock vendor helper does not match its reviewed fingerprint")
            if target.metadata(path) and target.digest(path) != item["sha256"]:
                raise Error("Modified vendor helper must be preserved: " + path)
            target.restore(path, reference)
            plan["operations"].append({"path": path, "action": "restore_stock_vendor_helper", "after": item["sha256"]})
        for path in vendor["optional_aliases"]:
            current, stock = target.metadata(path), reference.metadata(path)
            if current and (not stock or current["type"] != stock["type"] or
                            (current["type"] == "regular" and target.digest(path) != reference.digest(path))):
                raise Error("Unrecognized vendor alias must be preserved: " + path)
            if stock:
                target.restore(path, reference)
                plan["operations"].append({"path": path, "action": "restore_stock_alias"})
        # Revert only the explicit label targets and protected library trees.
        # Added/modified third-party files in those trees are never discarded.
        label_paths = {partition_path(p) for p in hardening["explicit_system_labels"]}
        label_paths.add("/etc/mumu-configs/currentApp")
        for path in hardening["offline_label_trees"]:
            label_paths.update(reference.tree(path))
        for path in sorted(label_paths):
            stock, current = reference.metadata(path), target.metadata(path)
            if not stock or not current or stock["type"] != current["type"]:
                raise Error("Label restoration target differs from stock: " + path)
            target.set_metadata(path, stock)
            plan["operations"].append({"path": path, "action": "restore_stock_metadata"})
        # The old hardener ran restorecon -RF /system. Revert that global label
        # pass only on stock-identical objects. A modified or additional file is
        # somebody else's work; retain it and report the unrecoverable metadata.
        print("Checking stock-identical system metadata and preserving other files...", flush=True)
        unresolved = []
        for path, stock in reference.tree("/").items():
            if path in label_paths or path in expected:
                continue
            current = target.metadata(path)
            if not current:
                continue
            if current["type"] != stock["type"]:
                unresolved.append(path)
                continue
            same = (stock["type"] == "directory" or
                    (stock["type"] == "symlink" and current.get("link") == stock.get("link")) or
                    (stock["type"] == "regular" and target.digest(path) == reference.digest(path)))
            # Restore labels, not unrelated ownership or permission choices.
            if same and current["xattrs"].get("security.selinux") != stock["xattrs"].get("security.selinux"):
                changed = {**current, "xattrs": dict(current["xattrs"])}
                if "security.selinux" in stock["xattrs"]:
                    changed["xattrs"]["security.selinux"] = stock["xattrs"]["security.selinux"]
                else:
                    changed["xattrs"].pop("security.selinux", None)
                target.set_metadata(path, changed)
                plan["operations"].append({"path": path, "action": "restore_stock_selinux_label"})
            elif not same:
                unresolved.append(path)
        plan["preserved_modified_stock_paths"] = unresolved
        # Verify every project-owned addition before deleting anything from the copy.
        additions = {"/etc/ksu-emulator/" + n: h for n, h in bundle["files"].items()
                     if n not in {"manager.apk", "ksu-emulator.rc"}}
        additions["/etc/init/ksu-emulator.rc"] = bundle["files"]["ksu-emulator.rc"]
        additions.update({partition_path(p): sha256(ROOT / src) for p, src in vendor["boot_files"].items()})
        for name, source in hardening["boot_files"].items():
            path = "/etc/init/" + name if name.endswith(".rc") else "/etc/ksu-mumu-policy/" + name
            additions[path] = sha256(ROOT / source)
        for path, digest in additions.items():
            if target.metadata(path):
                if target.digest(path) != digest:
                    raise Error("Modified project file must be preserved: " + path)
                target.remove(path)
                plan["operations"].append({"path": path, "action": "remove_project_file", "before": digest})
        # These receipts have instance-specific content; validate their shape and scope.
        state_path = "/etc/ksu-mumu-policy/state.json"
        if target.metadata(state_path):
            state = json.loads(target.read(state_path))
            if state.get("profile") != profile_id or state.get("schema") not in {1, 2}:
                raise Error("Unrecognized hardening receipt")
            target.remove(state_path)
        receipt = "/etc/ksu-mumu-policy/offline-labels.sha256"
        if target.metadata(receipt):
            if not re.fullmatch(rb"[0-9a-f]{64}\n", target.read(receipt)):
                raise Error("Unrecognized offline label receipt")
            target.remove(receipt)
        for path in ("/etc/ksu-mumu-policy", "/etc/ksu-emulator"):
            if target.metadata(path):
                if set(target.tree(path)) != {path}:
                    raise Error("Unknown files remain in project directory: " + path)
                target.remove(path)
        restored = directory / "restored-system.qcow2"
        target.build(restored)
        plan["post_edit_filesystem_repaired"] = target.post_edit_repaired
        for operation in plan["operations"]:
            if "after" in operation and target.digest(operation["path"]) != operation["after"]:
                raise Error("Restored file changed during filesystem reconciliation: " + operation["path"])
        if mumu.info(index)["state"] != "stopped" or sha256(disk) != plan["system_before_sha256"]:
            raise Error("Selected instance changed while preparing restoration")
        plan.update(phase="prepared", restored_system_sha256=sha256(restored))
        save_json(plan_path, plan)
        return {"plan": str(plan_path), "instance": index, "phase": "prepared", "operations": len(plan["operations"]),
                "userdata_reset": False, "instance_stopped": True,
                "expected_stock_selinux_mode": "Permissive",
                "limitation": "Factory metadata and vendor receiver defaults are restored; lost pre-hardening custom labels/state cannot be reconstructed."}
    except Exception as exc:
        plan.update(phase="failed", error=str(exc))
        save_json(plan_path, plan)
        raise
    finally:
        # These are generated scratch volumes, never the selected instance or
        # its retained rollback image. Keep only the prepared result and record.
        for name in ("reference", "working"):
            if (directory / name).is_dir():
                shutil.rmtree(directory / name)


def apply_removal(mumu: MuMu, index: int, plan_path: Path) -> dict:
    plan_path = plan_path.expanduser().resolve()
    plan = json.loads(plan_path.read_text())
    resumable = {"prepared", "stock-system-published", "runtime-quarantined", "manager-removed", "failed-after-publication"}
    if plan.get("schema") != 1 or plan.get("instance") != index or plan.get("phase") not in resumable:
        raise Error("Expected a prepared restoration plan for this explicit instance")
    profile = load_profile(plan["profile"])
    mumu.validate_app(profile)
    device = mumu.info(index)
    if device["state"] != "stopped" or device["bundle_path"] != plan["bundle_path"]:
        raise Error("Restoration plan does not match the stopped instance")
    if mumu.settings(index) != plan["settings"]:
        raise Error("Instance settings changed after the restoration plan")
    disk = Path(device["bundle_path"]) / "system.qcow2"
    restored = plan_path.parent / "restored-system.qcow2"
    current_hash = sha256(disk)
    if sha256(restored) != plan["restored_system_sha256"]:
        raise Error("A restoration disk changed after preflight")
    rollback = plan_path.parent / "original-system.qcow2"
    publish = current_hash == plan["system_before_sha256"]
    if plan["phase"] == "prepared" and not publish:
        raise Error("The selected system disk changed after preflight")
    if not rollback.exists():
        if not publish:
            raise Error("Cannot resume without the verified original-system backup")
        shutil.copyfile(disk, rollback)
    if sha256(rollback) != plan["system_before_sha256"]:
        raise Error("Rollback copy failed verification")
    stage = disk.with_name("system.qcow2.removal-" + uuid.uuid4().hex)
    try:
        if publish:
            shutil.copyfile(restored, stage)
            if sha256(stage) != plan["restored_system_sha256"] or mumu.info(index)["state"] != "stopped" or sha256(disk) != plan["system_before_sha256"]:
                raise Error("Instance or restoration disk changed before publication")
            stage.chmod(disk.stat().st_mode & 0o777)
            stage.replace(disk)
        else:
            # A stock boot can legitimately change qcow2 bookkeeping. Never
            # overwrite it with an old prepared image during a resume. Verify
            # restored contents and absent init integration on a read-only copy.
            proof = plan_path.parent / ("resume-" + uuid.uuid4().hex)
            try:
                volume = SystemVolume(disk, proof, Ext4Tools())
                for operation in plan["operations"]:
                    if "after" in operation and volume.digest(operation["path"]) != operation["after"]:
                        raise Error("Restored file changed before resume: " + operation["path"])
                for path in ("/etc/init/ksu-emulator.rc", "/etc/init/ksu-mumu-policy.rc", "/etc/init/ksu-mumu-platform.rc"):
                    if volume.metadata(path):
                        raise Error("Init integration reappeared; refusing to resume: " + path)
            finally:
                shutil.rmtree(proof, ignore_errors=True)
            if mumu.info(index)["state"] != "stopped" or sha256(disk) != current_hash:
                raise Error("Instance changed during resume verification")
        plan["phase"] = "stock-system-published"
        save_json(plan_path, plan)
        # Bootstrap only this lab/selected instance, through the same vendor
        # setting used by installation. Always stop and disable it on failure.
        mumu.configure(index, vmRootEnable=True, systemWritable=True)
        adb = mumu.start(index)
        if adb.shell("id -u") != "0":
            plan["bootstrap_retries"] = []
            adb = boot_with_vendor_root(mumu, index, adb.shell("cat /proc/sys/kernel/random/boot_id"),
                                        plan["bootstrap_retries"], enabled=True)
        modules = adb.shell("cat /proc/modules")
        if re.search(r"^(kernelsu|susfs_guard_lkm) ", modules, re.M):
            raise Error("A root module survived the stock-system cold boot")
        if saved_config(adb, root=False) != plan["preserved_config_hashes"]:
            raise Error("KernelSU settings changed since removal preflight")
        quarantine = "/data/adb/ksu-removal-" + plan_path.parent.name
        if not re.fullmatch(r"/data/adb/ksu-removal-[0-9a-f]{32}", quarantine):
            raise Error("Unexpected restoration record directory")
        adb.shell("mkdir -p -m 0700 " + quarantine)
        for source, name in QUARANTINE.items():
            adb.shell(f"if [ -e {source} ] || [ -L {source} ]; then "
                      f"[ ! -e {quarantine}/{name} ] && [ ! -L {quarantine}/{name} ] || exit 1; "
                      f"mv {source} {quarantine}/{name}; fi")
        disabled = plan.get("susfs_disabled")
        if disabled is None:  # Resume records made before this field was added.
            disabled = adb.shell(f"if [ -f {quarantine}/mumu_susfs/disable ] || "
                                 f"[ -f {quarantine}/mumu_susfs-update/disable ]; then echo disabled; fi") == "disabled"
        preference = {"schema": 1, "profile": profile["id"], "susfs_disabled": disabled}
        receipt = "/data/adb/ksu/.mumu-restoration.json"
        adb.shell("set -e; mkdir -p /data/adb/ksu; umask 077; printf '%s\\n' " +
                  shlex.quote(json.dumps(preference)) + f" > {receipt}.new; mv {receipt}.new {receipt}")
        plan.update(phase="runtime-quarantined", quarantine=quarantine)
        save_json(plan_path, plan)
        manager = adb.shell("pm path " + profile["ksu_package"], check=False)
        if manager:
            if not manager.startswith("package:/") or len(manager.splitlines()) != 1:
                raise Error("Manager changed during restoration")
            if adb.shell("sha256sum " + shlex.quote(manager[8:])).split()[0] != plan["manager_sha256"]:
                raise Error("Manager changed during restoration")
            answer = adb.shell("cmd package uninstall -k " + profile["ksu_package"], timeout=120)
            if answer.strip() != "Success":
                raise Error("PackageManager did not retain-data uninstall Manager: " + answer)
        plan["phase"] = "manager-removed"
        save_json(plan_path, plan)
        _, vendor = vendor_specification(profile["id"])
        companion = adb.shell("pm path " + vendor["companion_package"])
        if not companion.startswith("package:/") or len(companion.splitlines()) != 1 or adb.shell("sha256sum " + shlex.quote(companion[8:])).split()[0] != vendor["companion_apk_sha256"]:
            raise Error("Vendor companion changed; preserving its component setting")
        adb.shell("pm default-state " + vendor["disabled_receiver"])
        spec = json.loads((ROOT / f"profiles/{profile['id']}/restoration.json").read_text())
        for path in spec["userdata_label_trees"]:
            adb.shell(f"if [ -d {path} ]; then restorecon -RF {path}; fi")
        adb.shell("sync")
        plan["vendor_root_disable_boots"] = []
        adb = boot_with_vendor_root(mumu, index, adb.shell("cat /proc/sys/kernel/random/boot_id"),
                                    plan["vendor_root_disable_boots"], enabled=False)
        result = {"instance": index, "boot_id": adb.shell("cat /proc/sys/kernel/random/boot_id"),
                  "adb_uid": adb.shell("id -u"), "kernel_modules": adb.shell("cat /proc/modules"),
                  "manager_installed": bool(adb.shell("pm path " + profile["ksu_package"], check=False)),
                  "core_ready": adb.shell("getprop sys.ksu_emulator.ready"),
                  "susfs_ready": adb.shell("getprop sys.ksu_mumu.susfs_ready"),
                  "stock_selinux_mode": adb.shell("getenforce"),
                  "quarantine": quarantine, "rollback_disk": str(rollback), "userdata_reset": False}
        if result["adb_uid"] != "2000" or result["manager_installed"] or result["core_ready"] == "1" or result["susfs_ready"] == "1" or re.search(r"^(kernelsu|susfs_guard_lkm) ", result["kernel_modules"], re.M):
            raise Error("Stock cold-boot verification failed: " + json.dumps(result))
        plan.update(phase="removed", verification=result)
        save_json(plan_path, plan)
        return {**result, "record": str(plan_path), "removed": True}
    except Exception as exc:
        plan.update(phase="failed-after-publication", error=str(exc))
        save_json(plan_path, plan)
        mumu.stop(index)
        mumu.configure(index, vmRootEnable=False)
        raise Error(f"Restoration stopped safely: {exc}. Record and rollback disk: {plan_path}") from exc
    finally:
        stage.unlink(missing_ok=True)
