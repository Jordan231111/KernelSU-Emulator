"""Pinned MuMu SUSFS build, standard KernelSU module packaging and inspection."""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import uuid
import zipfile
from pathlib import Path

from .build import download, extract_source, prepare_toolchain
from .bundle import verify_recipe
from .common import PROFILE_ID, ROOT, Error, load_profile, run, save_json, sha256
from .elf import module_info, verify_imports
from .profiles import HEX256, ID_PATTERN, build_settings, expected_vermagic, matches, repository_file
from .mumu import MuMu

SCRIPT_TEMPLATES = {name: f"scripts/susfs-{name}.in" for name in ("customize.sh", "post-fs-data.sh")}
MODULE_FILES = {"module.prop", *SCRIPT_TEMPLATES, "skip_mount",
                "susfs_guard_lkm.ko", "susfs-sc", "ksu_susfs", "payload.sha256"}
RUNTIME_FILES = MODULE_FILES - {"customize.sh", "payload.sha256"}
RECIPE = ("scripts/Dockerfile", "scripts/build_module.py", "scripts/build-in-container.sh",
          *SCRIPT_TEMPLATES.values())
# Permit existing release bundles to be checked and installed with updated scripts.
LEGACY_BOOT_SCRIPT = "boot-completed.sh"
LEGACY_SCRIPT_HASHES = {
    "customize.sh": "650eb701920e23243102226b0330389ef8c414a8229433c4c8fb3f778c75c097",
    "post-fs-data.sh": "9a096a8c72676ca81652c8a1d6a85c2fc4de4e059882979f339f630f42661ed0",
    LEGACY_BOOT_SCRIPT: "8d047fd7209bef32c24a571d50167f6a07b15795178e0cf475d0cbfd7232cc40",
}


def specification(profile_id: str = PROFILE_ID) -> tuple[dict, dict]:
    profile = load_profile(profile_id)
    spec = json.loads(repository_file(f"profiles/{profile_id}/susfs.json").read_text())
    if spec.get("schema") != 1 or spec.get("base_profile") != profile_id or spec.get("status") not in {"candidate", "verified"}:
        raise Error("Invalid SUSFS compatibility specification")
    for key in ("id", "module_id", "module_version", "susfs_version"):
        if not matches(r"[A-Za-z0-9_.-]+", spec.get(key)):
            raise Error(f"Invalid SUSFS field: {key}")
    if not matches(ID_PATTERN, spec["id"]) or not matches(ID_PATTERN, spec["module_id"]):
        raise Error("Invalid SUSFS identifier")
    if not isinstance(spec.get("module_version_code"), int) or isinstance(spec["module_version_code"], bool) or spec["module_version_code"] <= 0:
        raise Error("Invalid SUSFS module version code")
    for key in ("source", "userspace_source"):
        source = spec.get(key, {})
        if not isinstance(source, dict) or not isinstance(source.get("url"), str) or not source["url"].startswith("https://") or not matches(HEX256, source.get("sha256")):
            raise Error(f"SUSFS {key} must be checksum pinned")
    if not matches(HEX256, spec.get("userspace_sha256")):
        raise Error("The canonical SUSFS userspace binary must be checksum pinned")
    for patch in spec.get("patches", []):
        repository_file(patch)
    if not spec.get("patches") or not isinstance(spec.get("normalize_line_endings"), list):
        raise Error("SUSFS patch/normalization recipe is missing")
    for name in spec["normalize_line_endings"]:
        if not matches(r"kernel/[A-Za-z0-9_.-]+\.[ch]", name):
            raise Error("Invalid source normalization path")
    repository_file(spec.get("kernel_symbols"))
    return profile, spec


def recipe_files(profile: dict, spec: dict) -> tuple:
    settings = build_settings(profile)
    return tuple(dict.fromkeys((*RECIPE, settings["kernel_config"],
        f"profiles/{profile['id']}/profile.json", f"profiles/{profile['id']}/susfs.json",
        spec["kernel_symbols"], *settings["kernel_patches"], *spec["patches"])))


def template(name: str, profile: dict, spec: dict) -> str:
    content = repository_file(name).read_text()
    for key, value in {"KERNEL_RELEASE": profile["kernel_release"], "KERNEL_VERSION": profile["kernel_version"],
                       "CONFIG_SHA256": profile["config_gz_sha256"], "VENDOR_SHA256": profile["vendor_module_sha256"],
                       "SUSFS_VERSION": spec["susfs_version"], "KSU_PACKAGE": profile["ksu_package"]}.items():
        content = content.replace("@" + key + "@", value)
    return content


def payload_checksums(hashes: dict[str, str]) -> str:
    return "".join(f"{digest}  {name}\n" for name, digest in sorted(hashes.items()))


def build_susfs(output: Path | None = None, profile_id: str = PROFILE_ID) -> dict:
    profile, spec = specification(profile_id)
    output = (output or ROOT / "out" / spec["id"]).expanduser().resolve()
    output.mkdir(parents=True, exist_ok=True)
    (output / "manifest.json").unlink(missing_ok=True)
    inputs = {name: sha256(ROOT / name) for name in recipe_files(profile, spec)}
    print(f"Building {spec['id']} ({spec['status']})", flush=True)
    kernel = download(profile["sources"]["kernel"], ROOT / ".work/cache")
    source = download(spec["source"], ROOT / ".work/cache")
    userspace = download(spec["userspace_source"], ROOT / ".work/cache")
    with tarfile.open(userspace, "r:gz") as tar:
        binaries = [entry for entry in tar if entry.isfile() and entry.name.endswith("/ksu_susfs_arm64")]
        if len(binaries) != 1:
            raise Error("Expected one canonical ARM64 SUSFS client in its source archive")
        (output / "ksu_susfs").write_bytes(tar.extractfile(binaries[0]).read())
    if sha256(output / "ksu_susfs") != spec["userspace_sha256"]:
        raise Error("The canonical SUSFS client does not match its pin")
    parent = ROOT / ".work/builds"
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="susfs-", dir=parent) as tmp:
        work = Path(tmp)
        extract_source(kernel, work / "kernel")
        extract_source(source, work / "susfs")
        save_json(work / "build-plan.json", {"build": build_settings(profile), "susfs": spec})
        environment = prepare_toolchain()
        user = ["--user", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []
        command = ["docker", "run", "--rm", *user, "-v", f"{ROOT}:/src:ro", "-v", f"{work}:/build",
                   "-v", f"{output}:/out", environment["image_id"], "bash",
                   "/src/scripts/build-in-container.sh", "/build/build-plan.json"]
        if subprocess.run(command, check=False).returncode:
            raise Error("SUSFS compilation failed")
    if inputs != {name: sha256(ROOT / name) for name in inputs}:
        raise Error("SUSFS build recipe changed during compilation")
    module = output / "module"
    module.mkdir(exist_ok=True)
    for name in ("susfs_guard_lkm.ko", "susfs-sc", "ksu_susfs"):
        shutil.copyfile(output / name, module / name)
    (module / "module.prop").write_text(
        f"id={spec['module_id']}\nname=MuMu SUSFS\nversion={spec['module_version']} (control ABI {spec['susfs_version']})\n"
        f"versionCode={spec['module_version_code']}\nauthor=KernelSU-Emulator contributors\n"
        f"description=Independent engine {spec.get('engine_version', 'from pinned source')} at {spec['source_commit'][:8]}, with selected backports. MuMu ARM64 only; cold boot required for removal.\n")
    (module / "skip_mount").write_bytes(b"")
    for name, script_template in SCRIPT_TEMPLATES.items():
        (module / name).write_text(template(script_template, profile, spec), newline="\n")
    for name in ("post-fs-data.sh", "susfs-sc", "ksu_susfs"):
        (module / name).chmod(0o755)
    # KernelSU deliberately removes customize.sh after installation.
    runtime_hashes = {name: sha256(module / name) for name in RUNTIME_FILES}
    (module / "payload.sha256").write_text(payload_checksums(runtime_hashes), newline="\n")
    archive = output / (spec["id"] + ".zip")
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zipped:
        for name in sorted(MODULE_FILES):
            zipped.write(module / name, name)
    sources = output / "sources"
    sources.mkdir(exist_ok=True)
    shutil.copyfile(kernel, sources / "kernel.tar.gz")
    shutil.copyfile(source, sources / "susfs.tar.gz")
    shutil.copyfile(userspace, sources / "userspace.tar.gz")
    with tarfile.open(sources / "recipe.tar.gz", "w:gz") as tar:
        for name in (*recipe_files(profile, spec), "LICENSE", "NOTICE.md", "patches/LICENSE-GPL-2.0", "ksu.py"):
            tar.add(ROOT / name, arcname=name)
        for path in sorted((ROOT / "src").rglob("*.py")):
            tar.add(path, arcname=path.relative_to(ROOT))
    manifest = {"schema": 1, "kind": "mumu-susfs", "profile": profile, "specification": spec,
                "archive": archive.name, "archive_sha256": sha256(archive), "recipe": inputs,
                "files": {name: sha256(module / name) for name in sorted(MODULE_FILES)},
                "sources": {name: sha256(sources / name) for name in ("kernel.tar.gz", "susfs.tar.gz", "userspace.tar.gz", "recipe.tar.gz")},
                "build_environment": environment}
    save_json(output / "manifest.json", manifest)
    try:
        validate_susfs(output)
    except Exception:
        (output / "manifest.json").unlink(missing_ok=True)
        raise
    print(f"Verified bundle: {output}", flush=True)
    return {"bundle": str(output), "module_zip": str(archive), "status": spec["status"]}


def validate_susfs(directory: Path) -> dict:
    try:
        value = json.loads((directory / "manifest.json").read_text())
        profile, spec = specification(value["profile"]["id"])
        if value.get("schema") != 1 or value.get("kind") != "mumu-susfs" or value["profile"] != profile or value["specification"] != spec:
            raise Error("SUSFS bundle differs from its pinned compatibility specification")
        archive = directory / (spec["id"] + ".zip")
        if value["archive"] != archive.name or archive.is_symlink() or sha256(archive) != value["archive_sha256"]:
            raise Error("SUSFS ZIP integrity check failed")
        legacy = profile["id"] == PROFILE_ID and LEGACY_BOOT_SCRIPT in value["files"]
        module_files = MODULE_FILES | {LEGACY_BOOT_SCRIPT} if legacy else MODULE_FILES
        if set(value["files"]) != module_files:
            raise Error("Unexpected SUSFS payload file set")
        with zipfile.ZipFile(archive) as zipped:
            if len(zipped.namelist()) != len(module_files) or set(zipped.namelist()) != module_files:
                raise Error("Unsafe or incomplete SUSFS ZIP")
            for name in module_files:
                if hashlib.sha256(zipped.read(name)).hexdigest() != value["files"][name]:
                    raise Error(f"SUSFS payload changed: {name}")
            if value["files"]["ksu_susfs"] != spec["userspace_sha256"]:
                raise Error("The SUSFS client differs from its canonical pin")
            expected_scripts = LEGACY_SCRIPT_HASHES if legacy else {
                name: hashlib.sha256(template(source, profile, spec).encode()).hexdigest()
                for name, source in SCRIPT_TEMPLATES.items()
            }
            for name, digest in expected_scripts.items():
                if value["files"][name] != digest:
                    raise Error(f"SUSFS script differs from the selected install recipe: {name}")
            runtime_files = module_files - {"customize.sh", "payload.sha256"}
            payload = payload_checksums({name: value["files"][name] for name in runtime_files})
            if zipped.read("payload.sha256") != payload.encode():
                raise Error("SUSFS boot checksums do not cover the runtime payload")
            info = module_info(zipped.read("susfs_guard_lkm.ko"), expected_name="susfs_guard_lkm")
        if info["absolute_symbols"] or info["vermagic"].strip() != expected_vermagic(profile):
            raise Error("SUSFS module is bound to runtime addresses or has the wrong kernel ABI")
        verify_imports(info, repository_file(spec["kernel_symbols"]))
        if set(value["sources"]) != {"kernel.tar.gz", "susfs.tar.gz", "userspace.tar.gz", "recipe.tar.gz"}:
            raise Error("SUSFS corresponding source archives are incomplete")
        for name, digest in value["sources"].items():
            source = directory / "sources" / name
            if source.is_symlink() or sha256(source) != digest:
                raise Error(f"SUSFS source archive changed: {name}")
        if (value["sources"]["kernel.tar.gz"] != profile["sources"]["kernel"]["sha256"] or
                value["sources"]["susfs.tar.gz"] != spec["source"]["sha256"] or
                value["sources"]["userspace.tar.gz"] != spec["userspace_source"]["sha256"]):
            raise Error("SUSFS source archives are not the pinned upstream inputs")
        recipes = recipe_files(profile, spec)
        if legacy:
            recipes += ("scripts/susfs-boot-completed.sh",)
        verify_recipe(directory / "sources/recipe.tar.gz", value["recipe"], recipes, match_checkout=not legacy)
        return value
    except (KeyError, TypeError, OSError, ValueError, EOFError, tarfile.TarError, zipfile.BadZipFile) as exc:
        raise Error(f"Invalid SUSFS bundle: {exc}") from exc


def verify_susfs(mumu: MuMu, index: int, profile_id: str = PROFILE_ID) -> dict:
    profile, spec = specification(profile_id)
    mumu.validate_app(profile)
    adb = mumu.connect(index)
    ready = adb.shell("getprop sys.ksu_mumu.susfs_ready") == "1"
    fallback = adb.shell("getprop sys.ksu_mumu.susfs_fallback")
    result = {"instance": index, "version": None, "variant": None, "declared_features": [],
              "boot_configuration_ready": ready, "fallback": fallback or None, "path_counters": None,
              "verified": False, "behavior_tested": False,
              "note": "Checks startup and protocol identity. Counters are cumulative for this boot. "
                      "Feature declarations are reported by the engine."}
    if fallback:
        return result
    try:
        result["version"] = adb.su("/data/adb/ksud susfs version")
        result["variant"] = adb.su("/data/adb/ksud susfs variant")
        result["declared_features"] = adb.su("/data/adb/ksud susfs features").splitlines()
        result["path_counters"] = adb.su("cat /sys/module/susfs_guard_lkm/parameters/legacy_path_stats")
    except Error as exc:
        result["query_error"] = str(exc)
        return result
    result["verified"] = ready and result["version"] == spec["susfs_version"] and result["variant"] == "NON-GKI"
    return result


def update_legacy_archive(archive: Path, destination: Path, manifest: dict) -> None:
    data = archive.read_bytes()
    if hashlib.sha256(data).hexdigest() != manifest["archive_sha256"]:
        raise Error("SUSFS ZIP changed after validation")
    profile, spec = manifest["profile"], manifest["specification"]
    with zipfile.ZipFile(io.BytesIO(data)) as original:
        files = {name: original.read(name) for name in RUNTIME_FILES.difference(SCRIPT_TEMPLATES)}
    files.update({name: template(source, profile, spec).encode() for name, source in SCRIPT_TEMPLATES.items()})
    runtime_hashes = {name: hashlib.sha256(files[name]).hexdigest() for name in RUNTIME_FILES}
    files["payload.sha256"] = payload_checksums(runtime_hashes).encode()
    with zipfile.ZipFile(destination, "w", zipfile.ZIP_DEFLATED) as zipped:
        for name, content in sorted(files.items()):
            zipped.writestr(name, content)


def install_susfs(mumu: MuMu, index: int, bundle: Path, experimental: bool = False) -> dict:
    bundle = bundle.expanduser().resolve()
    manifest = validate_susfs(bundle)
    profile, spec = manifest["profile"], manifest["specification"]
    if spec["status"] != "verified":
        if not experimental:
            raise Error("Candidate SUSFS bundles require --experimental")
    from .install import verify
    if not verify(mumu, index, root=True, profile_id=profile["id"])["persistent_install_ready"]:
        raise Error("A verified KernelSU-Emulator base and authorized Shell are required")
    adb = mumu.connect(index)
    was_hardened = adb.shell("getprop sys.ksu_mumu_policy.enforcing_ready") == "1" and adb.su("cat /sys/fs/selinux/enforce") == "1"
    if adb.shell("getprop sys.ksu_mumu_policy.fallback") or adb.shell("getprop sys.ksu_mumu_policy.boot_health") == "failed":
        raise Error("Resolve the SELinux startup health failure before adding another kernel component")
    module_paths = [f"/data/adb/{tree}/{spec['module_id']}" for tree in ("modules", "modules_update")]
    # Updating a disabled module must not silently enable kernel hooks. Check
    # both locations: Manager may have already staged an update for next boot.
    was_disabled = adb.su("if " + " || ".join(f"[ -f {path}/disable ]" for path in module_paths) +
                          "; then echo disabled; fi") == "disabled"
    restored_preference = False
    receipt = "/data/adb/ksu/.mumu-restoration.json"
    module_present = adb.su("if " + " || ".join(f"[ -d {path} ]" for path in module_paths) +
                            "; then echo present; fi") == "present"
    if not module_present:
        saved = adb.su("cat " + receipt, check=False)
        if saved:
            preference = json.loads(saved)
            if not isinstance(preference, dict) or preference.get("schema") != 1 or preference.get("profile") != profile["id"] or not isinstance(preference.get("susfs_disabled"), bool):
                raise Error("Unrecognized retained SUSFS preference; preserve and inspect " + receipt)
            was_disabled |= preference["susfs_disabled"]
            restored_preference = True
    stage = "/data/local/tmp/mumu-susfs-" + uuid.uuid4().hex + ".zip"
    try:
        archive = bundle / manifest["archive"]
        archive_hash = manifest["archive_sha256"]
        with tempfile.TemporaryDirectory(prefix="ksu-susfs-install-") as temp:
            if LEGACY_BOOT_SCRIPT in manifest["files"]:
                updated = Path(temp) / archive.name
                update_legacy_archive(archive, updated, manifest)
                archive, archive_hash = updated, sha256(updated)
            adb.push(archive, stage)
        uploaded = adb.shell("sha256sum " + shlex.quote(stage)).split()
        if not uploaded or uploaded[0] != archive_hash:
            raise Error("The uploaded SUSFS ZIP differs from the checked bundle")
        print(adb.su("/data/adb/ksud module install " + shlex.quote(stage)), flush=True)
    finally:
        try:
            adb.shell("rm -f " + shlex.quote(stage), check=False)
        except (Error, OSError):
            pass
    if was_disabled:
        adb.su("set -e; " + "; ".join(
            f"if [ -d {path} ]; then touch {path}/disable; fi" for path in module_paths))
    mumu.stop(index)
    mumu.start(index)
    if was_hardened:
        from .hardening import wait_hardening
        if not wait_hardening(mumu, index, profile["id"])["verified"]:
            raise Error("SELinux service checks failed after SUSFS installation")
    if was_disabled:
        adb = mumu.connect(index)
        if adb.su(f"test -f {module_paths[0]}/disable && echo disabled") != "disabled":
            raise Error("SUSFS update did not preserve the disabled state")
        if adb.shell("getprop sys.ksu_mumu.susfs_ready") == "1":
            raise Error("SUSFS reported ready despite the preserved disabled state")
        if restored_preference:
            adb.su("rm " + receipt)
        return {"instance": index, "installed": True, "enabled": False,
                "behavior_tested": False, "note": "Updated while disabled; enable in Manager and cold-boot to use it"}
    result = verify_susfs(mumu, index, profile["id"])
    if not result["verified"]:
        raise Error("SUSFS startup did not complete. See /data/adb/ksu-emulator/susfs.log.")
    if restored_preference:
        mumu.connect(index).su("rm " + receipt)
    return result
