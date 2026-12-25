import io
import os
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout
from zipfile import ZipFile

from package import digest, windows_archive
from repro import compare_archives


class ReproduciblePackageTest(unittest.TestCase):
    def test_windows_zip_ignores_file_times_and_rejects_changed_content(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archives = []
            for build, stamp in [("first", 1_100_000_000), ("second", 1_700_000_000)]:
                stage = root / build / "axp"
                stage.mkdir(parents=True)
                binary = stage / "axp.exe"
                binary.write_bytes(b"test binary")
                os.utime(binary, (stamp, stamp))
                archive = stage.parent / "axp.zip"
                windows_archive(stage, archive)
                archives.append(archive)
                with ZipFile(archive) as bundle:
                    self.assertEqual(bundle.read("axp/axp.exe"), b"test binary")
                    self.assertEqual(bundle.getinfo("axp/axp.exe").date_time, (1980, 1, 1, 0, 0, 0))
                archive.with_suffix(".zip.sha256").write_bytes(f"{digest(archive)}  axp.zip\n".encode())
            with redirect_stdout(io.StringIO()):
                compare_archives(*archives)
                binary.write_bytes(b"changed binary")
                windows_archive(stage, archives[1])
                with self.assertRaisesRegex(ValueError, "Incorrect SHA-256 sidecar"):
                    compare_archives(*archives)
                archives[1].with_suffix(".zip.sha256").write_bytes(
                    f"{digest(archives[1])}  axp.zip\n".encode()
                )
                with self.assertRaisesRegex(ValueError, "Rebuilt archive differs"):
                    compare_archives(*archives)
