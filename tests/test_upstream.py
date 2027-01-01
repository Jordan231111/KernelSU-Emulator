import io
import tarfile
import tempfile
import unittest
from pathlib import Path

from src.ksu_emulator.common import Error
from src.ksu_emulator.upstream import source_uapi_version


class UapiVersionTests(unittest.TestCase):
    def read_version(self, declarations):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "source.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                for name, text in declarations:
                    item = tarfile.TarInfo(name)
                    data = text.encode()
                    item.size = len(data)
                    tar.addfile(item, io.BytesIO(data))
            return source_uapi_version(archive)

    def test_legacy_define_and_v350_typed_constant(self):
        for declaration in ("#define KERNEL_SU_UAPI_VERSION 7\n",
                            "static const __u32 KERNEL_SU_UAPI_VERSION = 7;\n"):
            with self.subTest(declaration=declaration):
                self.assertEqual(self.read_version([("source/uapi/supercall.h", declaration)]), 7)

    def test_ambiguous_or_computed_contract_is_not_guessed(self):
        for declaration in ("#define KERNEL_SU_UAPI_VERSION 7 + 1\n",
                            "// #define KERNEL_SU_UAPI_VERSION 7\n",
                            "#define KERNEL_SU_UAPI_VERSION 7\n#define KERNEL_SU_UAPI_VERSION 8\n"):
            with self.subTest(declaration=declaration), self.assertRaises(Error):
                self.read_version([("source/uapi/supercall.h", declaration)])

    def test_multiple_headers_are_rejected(self):
        with self.assertRaises(Error):
            self.read_version([(name + "/uapi/supercall.h", "#define KERNEL_SU_UAPI_VERSION 7\n")
                               for name in ("source", "other")])
