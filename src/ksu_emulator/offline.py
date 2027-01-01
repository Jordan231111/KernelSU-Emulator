"""Bounded edits to an extracted system partition; publication is separate."""
from __future__ import annotations

import hashlib
import re
import shutil
from pathlib import Path

from .common import Error, run, sha256
from .disk import Ext4Tools, debugfs_rows, partition_bounds


def guest_path(value: str) -> str:
    if not re.fullmatch(r"/[A-Za-z0-9_./@+\[\]-]*", value) or ".." in Path(value).parts:
        raise Error("Unsupported offline path: " + value)
    return value


class SystemVolume:
    def __init__(self, disk: Path, work: Path, tools: Ext4Tools, *, writable=False):
        self.work, self.tools, self.writable = work, tools, writable
        work.mkdir(parents=True)
        self.raw, self.part = work / "disk.raw", work / "system.ext4"
        run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", disk, self.raw], timeout=600)
        with self.raw.open("rb") as source:
            self.offset, self.size = partition_bounds(source.read(512), self.raw.stat().st_size)
            source.seek(self.offset)
            with self.part.open("wb") as target:
                remaining = self.size
                while remaining:
                    block = source.read(min(8 << 20, remaining))
                    if not block:
                        raise Error("Truncated system partition")
                    target.write(block)
                    remaining -= len(block)
        self.argument = tools.path(self.part, work)
        # No repair of reference material. Repairs affect only the disposable
        # working partition, and the caller still controls disk publication.
        self.repaired = tools.check_partition(self.argument, work, prepare=writable)

    def quoted(self, path: Path) -> str:
        value = self.tools.path(path, self.work)
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'

    def debug(self, command: str, *, write=False):
        if write and not self.writable:
            raise Error("The reference volume is read-only")
        result = self.tools.call("debugfs", (["-w"] if write else []) + ["-R", command, self.argument], self.work)
        return result.stdout.decode(errors="replace"), result.stderr.decode(errors="replace")

    def metadata(self, path: str) -> dict | None:
        path = guest_path(path)
        text, errors = self.debug("stat " + path)
        if "File not found" in errors:
            return None
        match = re.search(r"Inode:\s+(\d+)\s+Type:\s+(\w+)\s+Mode:\s+([0-7]+)", text)
        owner = re.search(r"User:\s+(\d+)\s+Group:\s+(\d+)", text)
        if not match or not owner:
            raise Error("Cannot inspect offline file: " + path + " " + errors[-300:])
        types = {"regular": 0o100000, "directory": 0o040000, "symlink": 0o120000}
        if match[2] not in types:
            raise Error("Unexpected special system file: " + path)
        result = {"inode": int(match[1]), "type": match[2], "mode": types[match[2]] | int(match[3], 8),
                  "uid": int(owner[1]), "gid": int(owner[2]), "xattrs": {}}
        xattrs, _ = self.debug("ea_list " + path)
        for name in re.findall(r"^\s+([A-Za-z0-9_.-]+) \(\d+\)", xattrs, re.M):
            local = self.work / "attribute"
            local.unlink(missing_ok=True)
            self.debug(f"ea_get -f {self.quoted(local)} {path} {name}")
            if not local.is_file():
                raise Error("Cannot read extended attribute: " + path + " " + name)
            result["xattrs"][name] = local.read_bytes().hex()
        if result["type"] == "symlink":
            link = re.search(r'Fast link dest: "([^"\n]*)"', text)
            if link:
                result["link"] = link[1]
            else:
                # Long ext4 symlinks live in data blocks. Address the inode
                # directly so neither reference nor guest target is followed.
                local = self.work / "symlink"
                local.unlink(missing_ok=True)
                self.debug(f"dump <{result['inode']}> {self.quoted(local)}")
                if not local.is_file() or not 0 < local.stat().st_size < 4096:
                    raise Error("Invalid system symlink body: " + path)
                result["link"] = local.read_bytes().decode("utf-8")
        return result

    def read(self, path: str) -> bytes:
        path = guest_path(path)
        local = self.work / "readback"
        local.unlink(missing_ok=True)
        self.debug(f"dump {path} {self.quoted(local)}")
        if not local.is_file():
            raise Error("Cannot extract system file: " + path)
        return local.read_bytes()

    def digest(self, path: str) -> str:
        return hashlib.sha256(self.read(path)).hexdigest()

    def tree(self, path: str) -> dict[str, dict]:
        pending, result = [guest_path(path)], {}
        while pending:
            directory = pending.pop()
            listing, _ = self.debug("ls -p " + directory)
            # The factory image includes the literal /bin/[ applet. Brackets
            # are data for debugfs (no shell is involved), and remain bounded.
            rows = []
            for line in listing.splitlines():
                fields = line.split("/")
                if len(fields) >= 7 and fields[1].isdigit():
                    name = fields[5]
                    if name not in (".", ".."):
                        guest_path("/" + name)
                    rows.append((int(fields[1]), int(fields[2], 8), name))
                elif line.startswith("/"):
                    raise Error("Malformed system directory entry")
            if not any(name == "." for _, _, name in rows):
                raise Error("Cannot enumerate system directory: " + directory)
            for _, mode, name in rows:
                if name == "..":
                    continue
                entry = directory if name == "." else directory.rstrip("/") + "/" + name
                result[entry] = self.metadata(entry)
                if name != "." and mode & 0o170000 == 0o040000:
                    pending.append(entry)
                if len(result) > 8192:
                    raise Error("System subtree exceeds the removal bound")
        return result

    def set_metadata(self, path: str, metadata: dict) -> None:
        path = guest_path(path)
        old = self.metadata(path)
        if old is None or old["type"] != metadata["type"]:
            raise Error("Metadata target changed type: " + path)
        for field in ("mode", "uid", "gid"):
            value = oct(metadata[field]) if field == "mode" else str(metadata[field])
            # debugfs takes a leading 0 octal spelling, not Python's 0o prefix.
            value = value.replace("0o", "0")
            self.debug(f"set_inode_field <{old['inode']}> {field} {value}", write=True)
        for name in old["xattrs"].keys() - metadata["xattrs"].keys():
            self.debug(f"ea_rm {path} {name}", write=True)
        for name, value in metadata["xattrs"].items():
            local = self.work / "attribute"
            local.write_bytes(bytes.fromhex(value))
            self.debug(f"ea_set -f {self.quoted(local)} {path} {name}", write=True)
        observed = self.metadata(path)
        if any(observed[key] != metadata[key] for key in ("type", "mode", "uid", "gid", "xattrs")):
            raise Error("Restored metadata failed readback: " + path)

    def restore(self, path: str, reference: "SystemVolume") -> None:
        path = guest_path(path)
        stock = reference.metadata(path)
        if stock is None:
            raise Error("Reference file is absent: " + path)
        current = self.metadata(path)
        if current and current["type"] == "directory":
            if stock["type"] != "directory":
                raise Error("Refusing to replace a system directory: " + path)
        elif stock["type"] == "directory":
            if current:
                raise Error("Refusing to replace a file with a directory: " + path)
            self.debug("mkdir " + path, write=True)
        else:
            if current:
                self.debug("rm " + path, write=True)
            if stock["type"] == "symlink":
                target = stock["link"]
                if not re.fullmatch(r"[A-Za-z0-9_./@+-]+", target):
                    raise Error("Unsafe reference symlink spelling")
                self.debug(f"symlink {path} {target}", write=True)
            else:
                local = self.work / "replacement"
                local.write_bytes(reference.read(path))
                self.debug(f"write {self.quoted(local)} {path}", write=True)
                if self.digest(path) != sha256(local):
                    raise Error("Restored contents failed readback: " + path)
        self.set_metadata(path, stock)

    def replace_file(self, path: str, data: bytes) -> None:
        """Replace an existing regular file, retaining its ownership and labels."""
        path = guest_path(path)
        metadata = self.metadata(path)
        if not metadata or metadata["type"] != "regular":
            raise Error("Expected an existing regular system file: " + path)
        local = self.work / "replacement"
        local.write_bytes(data)
        self.debug("rm " + path, write=True)
        self.debug(f"write {self.quoted(local)} {path}", write=True)
        self.set_metadata(path, metadata)
        if self.digest(path) != hashlib.sha256(data).hexdigest():
            raise Error("Replacement contents failed readback: " + path)

    def remove(self, path: str) -> None:
        path = guest_path(path)
        if path == "/":
            raise Error("Refusing to remove a filesystem root")
        item = self.metadata(path)
        if item is None:
            return
        self.debug(("rmdir " if item["type"] == "directory" else "rm ") + path, write=True)
        if self.metadata(path) is not None:
            raise Error("Removal failed: " + path)

    def build(self, output: Path) -> None:
        if not self.writable or self.part.stat().st_size != self.size:
            raise Error("Invalid writable system partition")
        # debugfs can leave an unreferenced external-xattr block allocated after
        # removing the last shared label on MuMu's old ext4 image. Reconcile the
        # disposable working copy, then require a completely clean readback.
        self.post_edit_repaired = self.tools.check_partition(self.argument, self.work, prepare=True)
        with self.raw.open("r+b") as target, self.part.open("rb") as source:
            target.seek(self.offset)
            shutil.copyfileobj(source, target, 8 << 20)
        run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", self.raw, output], timeout=600)
        run(["qemu-img", "check", output], timeout=180)
