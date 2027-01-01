import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.package_release import source_files


class ReleaseInventoryTests(unittest.TestCase):
    def test_working_tree_deletions_additions_and_ignored_outputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(["git", "init", "-q", root], check=True)
            (root / "patches").mkdir()
            (root / "patches/retired.patch").write_text("old patch")
            (root / "README.md").write_text("documentation")
            (root / ".gitignore").write_text("out/\npatches/*.bak\n")
            subprocess.run(["git", "-C", root, "add", "."], check=True)
            (root / "patches/retired.patch").unlink()
            (root / "patches/current.patch").write_text("replacement")
            (root / "patches/current.patch.bak").write_text("generated backup")
            (root / "out").mkdir()
            (root / "out/probe.bin").write_bytes(b"generated")
            files = source_files(root)
            self.assertEqual(set(files), {"README.md", ".gitignore", "patches/current.patch"})
            self.assertTrue(all(p.is_file() for p in files.values()))


if __name__ == "__main__":
    unittest.main()
