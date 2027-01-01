import hashlib
import json
import shutil
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from src.ksu_emulator.common import Error, load_profile, run
from src.ksu_emulator.disk import Ext4Tools
from src.ksu_emulator.offline import SystemVolume, guest_path
from src.ksu_emulator.removal import removal_bundle, apply_removal, decode_feature_preferences


class RemovalValidationTests(unittest.TestCase):
    def test_feature_settings_comparison_ignores_hashmap_serialization_order(self):
        def encode(values):
            return struct.pack("<III", 0x7F4B5355, 1, len(values)) + b"".join(struct.pack("<IQ", *pair) for pair in values)
        before = encode([(6, 0), (4, 1), (10003, 0)])
        after = encode([(10003, 0), (6, 0), (4, 1)])
        self.assertNotEqual(before, after)
        self.assertEqual(decode_feature_preferences(before), decode_feature_preferences(after))
        self.assertNotEqual(decode_feature_preferences(before), decode_feature_preferences(encode([(6, 1), (4, 1), (10003, 0)])))
        with self.assertRaises(Error):
            decode_feature_preferences(encode([(6, 0), (6, 1)]))

    def test_paths_are_data_and_cannot_escape(self):
        for path in ("/", "/bin/[", "/vendor/etc/init/service@1.0.rc"):
            self.assertEqual(guest_path(path), path)
        for path in ("/../system", "/etc/../bin", "/x;rm", "/x\ny", "relative"):
            with self.assertRaises(Error):
                guest_path(path)

    def test_old_bundle_is_only_removal_evidence_and_still_checks_bytes(self):
        profile = load_profile()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            files = {}
            for name in ("kernelsu.ko", "ksud", "manager.apk", "boot.sh", "ksu-emulator.rc", "payload.sha256", "ksu-probe"):
                (root / name).write_bytes(name.encode())
                files[name] = hashlib.sha256(name.encode()).hexdigest()
            old = {**profile, "ksu_version": 1, "ksu_source_commit": "old"}
            manifest = {"schema": 1, "profile": old, "files": files}
            (root / "manifest.json").write_text(json.dumps(manifest))
            self.assertEqual(removal_bundle(root, profile)["profile"]["ksu_version"], 1)
            (root / "boot.sh").write_bytes(b"modified")
            with self.assertRaisesRegex(Error, "file changed"):
                removal_bundle(root, profile)

    def test_plan_cannot_select_another_instance(self):
        with tempfile.TemporaryDirectory() as temp:
            plan = Path(temp) / "plan.json"
            plan.write_text(json.dumps({"schema": 1, "instance": 3, "phase": "prepared"}))
            mumu = Mock()
            with self.assertRaisesRegex(Error, "explicit instance"):
                apply_removal(mumu, 0, plan)
            self.assertFalse(mumu.mock_calls)


class OfflineRestorationTests(unittest.TestCase):
    def test_real_ext4_metadata_symlinks_and_unrelated_file_survive(self):
        mkfs = shutil.which("mke2fs") or "/opt/homebrew/opt/e2fsprogs/sbin/mke2fs"
        if not Path(mkfs).is_file() or not shutil.which("qemu-img"):
            self.skipTest("qemu-img and e2fsprogs are required for the real image fixture")
        tools = Ext4Tools()
        if tools.docker:
            self.skipTest("The small ext4 fixture uses host e2fsprogs")
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            part = work / "fixture.ext4"
            with part.open("wb") as stream:
                stream.truncate(8 << 20)
            run([mkfs, "-q", "-F", "-t", "ext4", "-I", "128", part])
            data = work / "content"
            data.write_bytes(b"factory-file\n")
            run([tools.host["debugfs"], "-w", "-R", f'write "{data}" /owned', part])
            run([tools.host["debugfs"], "-w", "-R", f'write "{data}" /unrelated', part])
            long_link = "/target/" + "a" * 100
            for name, target in (("short", "/owned"), ("long", long_link)):
                run([tools.host["debugfs"], "-w", "-R", f"symlink /{name} {target}", part])
            raw = work / "disk.raw"
            header = bytearray(512)
            header[510:512] = b"\x55\xaa"
            header[450] = 0x83
            struct.pack_into("<II", header, 454, 2048, part.stat().st_size // 512)
            with raw.open("wb") as stream, part.open("rb") as source:
                stream.write(header)
                stream.seek(1 << 20)
                shutil.copyfileobj(source, stream)
            qcow = work / "disk.qcow2"
            run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", raw, qcow])
            reference = SystemVolume(qcow, work / "reference", tools)
            edited = SystemVolume(qcow, work / "edited", tools, writable=True)
            self.assertEqual(reference.metadata("/long")["link"], long_link)
            unchanged = edited.digest("/unrelated")
            original = reference.metadata("/owned")
            changed = {**original, "uid": 1234, "mode": 0o100600,
                       "xattrs": {"security.selinux": b"u:object_r:system_file:s0\0".hex()}}
            edited.set_metadata("/owned", changed)
            self.assertEqual(edited.metadata("/owned")["uid"], 1234)
            edited.restore("/owned", reference)
            edited.remove("/long")
            edited.restore("/long", reference)
            for key in ("mode", "uid", "gid", "xattrs"):
                self.assertEqual(edited.metadata("/owned")[key], original[key])
            self.assertEqual(edited.metadata("/long")["link"], long_link)
            self.assertEqual(edited.digest("/unrelated"), unchanged)
            with self.assertRaises(Error):
                edited.remove("/")
            edited.build(work / "restored.qcow2")


if __name__ == "__main__":
    unittest.main()
