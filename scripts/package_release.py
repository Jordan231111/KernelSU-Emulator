#!/usr/bin/env python3
"""Package a matching checkout and checked bundles; never publish or include VM data."""

import argparse
import hashlib
import os
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ksu_emulator.bundle import validate_bundle
from ksu_emulator.common import ROOT, Error, run, sha256
from ksu_emulator.profiles import status
from ksu_emulator.susfs import validate_susfs


def source_files(root):
    """Include working-tree additions and honor intentional tracked deletions."""
    names = run(["git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"]).stdout.decode().split("\0")
    deleted = set(run(["git", "-C", root, "ls-files", "-z", "--deleted"]).stdout.decode().split("\0"))
    roots = {"src", "native", "scripts", "profiles", "patches", "docs", "tests", ".github"}
    top = {"README.md", "LICENSE", "NOTICE.md", "ksu.py", ".gitignore", ".gitattributes"}
    return {name: root / name for name in names
            if name and name not in deleted and (name in top or Path(name).parts[0] in roots)}


def package(core, susfs, output):
    core, susfs, output = (p.expanduser().resolve() for p in (core, susfs, output))
    first, second = validate_bundle(core), validate_susfs(susfs)
    if first["profile"] != second["profile"]:
        raise Error("Core and SUSFS profiles differ")
    if (
        status(first["profile"]) != "verified"
        or second["specification"]["status"] != "verified"
    ):
        raise Error("Release packaging requires qualified profiles")
    checksum = output.with_suffix(output.suffix + ".sha256")
    if output.exists() or checksum.exists():
        raise Error("Output already exists; select a new archive path")
    files = source_files(ROOT)
    missing = (set(first["recipe"]) | set(second["recipe"])) - set(files)
    if missing:
        raise Error("Package source inventory omits build inputs: " + ", ".join(sorted(missing)))
    for prefix, directory, manifest in (
        ("out/core", core, first),
        ("out/susfs", susfs, second),
    ):
        names = ["manifest.json"]
        names += (
            sorted(manifest["files"])
            if prefix.endswith("core")
            else [manifest["archive"]]
        )
        names += [
            "sources/" + name
            for name in manifest.get("source_archives", manifest.get("sources", {}))
        ]
        files.update({prefix + "/" + name: directory / name for name in names})
    for name, path in files.items():
        if (
            path.is_symlink()
            or not path.is_file()
            or ".." in Path(name).parts
            or any(c in name for c in "\r\n\0")
        ):
            raise Error("Unsafe or missing package input: " + name)
    hashes = {name: sha256(path) for name, path in sorted(files.items())}
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix="ksu-release-", suffix=".zip", dir=output.parent)
    os.close(fd)
    temporary = Path(name)
    try:
        with zipfile.ZipFile(temporary, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, path in sorted(files.items()):
                archive.write(path, "KernelSU-Emulator/" + name)
            archive.writestr(
                "KernelSU-Emulator/SHA256SUMS.txt",
                "".join(f"{digest}  {name}\n" for name, digest in hashes.items()),
            )
        # Verify what actually entered the archive, not only the earlier reads.
        with zipfile.ZipFile(temporary) as archive:
            for name, digest in hashes.items():
                with archive.open("KernelSU-Emulator/" + name) as entry:
                    if hashlib.file_digest(entry, "sha256").hexdigest() != digest:
                        raise Error("Package input changed while archiving: " + name)
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    checksum.write_text(f"{sha256(output)}  {output.name}\n")
    return output, checksum


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, default=ROOT / "out/core")
    parser.add_argument("--susfs", type=Path, default=ROOT / "out/susfs")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        for path in package(args.core, args.susfs, args.output):
            print(path)
    except (Error, OSError, ValueError) as exc:
        parser.exit(1, f"Error: {exc}\n")
