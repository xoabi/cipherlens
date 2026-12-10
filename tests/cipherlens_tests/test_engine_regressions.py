"""Regression tests for inherited extraction failure handling and wordlists."""

from contextlib import contextmanager, redirect_stdout
import importlib
import importlib.util
import io
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch


try:
    engine = importlib.import_module("cipherlens_engine.engine")
    ENGINE_SKIP_REASON = ""
except Exception as error:
    engine = None
    ENGINE_SKIP_REASON = "Original engine dependencies unavailable: " + str(error)

# This original module uses only the standard library. Load its actual source
# independently so wordlist regressions run even without the optional engine.
_steghide_path = (Path(__file__).resolve().parents[2] / "cipherlens_engine" / "modules"
                  / "image" / "analysis" / "steghide.py")
_steghide_spec = importlib.util.spec_from_file_location("cipherlens_test_steghide", _steghide_path)
steghide = importlib.util.module_from_spec(_steghide_spec)
_steghide_spec.loader.exec_module(steghide)


@unittest.skipIf(engine is None, ENGINE_SKIP_REASON)
class WorkingDirectoryRegressionTests(unittest.TestCase):
    def make_veritas(self, directory):
        # Avoid preflight/argument parsing; exercise the real extraction method.
        veritas = object.__new__(engine.AnalysisEngine)
        keepers = Path(directory) / "keepers"
        keepers.mkdir()
        veritas._keeper_directory = str(keepers)
        return veritas

    def test_scan_error_restores_cwd_before_temporary_directory_cleanup(self):
        original_directory = Path.cwd()
        real_temporary_directory = tempfile.TemporaryDirectory
        scan_directories, directories_at_cleanup = [], []
        with real_temporary_directory() as directory:
            workspace = Path(directory)
            veritas = self.make_veritas(workspace)

            @contextmanager
            def tracked_temporary_directory():
                with real_temporary_directory(dir=workspace) as scan_directory:
                    scan_directories.append(Path(scan_directory))
                    try:
                        yield scan_directory
                    finally:
                        directories_at_cleanup.append(Path.cwd())

            try:
                os.chdir(workspace)
                with patch.object(engine.tempfile, "TemporaryDirectory", tracked_temporary_directory), \
                     patch.object(engine.magic, "from_buffer", return_value="application/octet-stream"), \
                     patch.object(engine.binwalk, "scan", side_effect=RuntimeError("scan failed")):
                    with self.assertRaisesRegex(RuntimeError, "scan failed"):
                        veritas.test_output(b"unrecognized candidate")
                self.assertEqual(Path.cwd(), workspace)
                self.assertEqual(directories_at_cleanup, [workspace])
                self.assertEqual(len(scan_directories), 1)
                self.assertFalse(scan_directories[0].exists())
            finally:
                os.chdir(original_directory)

    def test_relative_carved_file_is_kept_and_success_restores_cwd(self):
        original_directory = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            veritas = self.make_veritas(workspace)

            def scan(scan_path, **kwargs):
                self.assertNotEqual(Path.cwd(), workspace)
                self.assertEqual(Path(scan_path).read_bytes(), b"candidate bytes")
                Path("payload.bin").write_bytes(b"recovered bytes")
                result = SimpleNamespace(file=SimpleNamespace(path=scan_path), offset=16,
                                         description="Controlled regression payload")
                output = SimpleNamespace(carved={16: "payload.bin"}, extracted={})
                return [SimpleNamespace(results=[result],
                                        extractor=SimpleNamespace(output={scan_path: output}))]

            try:
                os.chdir(workspace)
                with patch.object(engine.magic, "from_buffer", return_value="application/octet-stream"), \
                     patch.object(engine.binwalk, "scan", side_effect=scan), redirect_stdout(io.StringIO()):
                    veritas.test_output(b"candidate bytes")
                self.assertEqual(Path.cwd(), workspace)
                self.assertEqual((workspace / "keepers" / "payload.bin").read_bytes(), b"recovered bytes")
            finally:
                os.chdir(original_directory)


class WordlistRegressionTests(unittest.TestCase):
    def image(self, directory, wordlist, password=None):
        args = SimpleNamespace(auto=False, steghide=True, password=password,
                               wordlist=str(wordlist))
        return SimpleNamespace(veritas=SimpleNamespace(args=args, results_directory=str(directory)))

    def test_blank_first_and_middle_lines_do_not_end_wordlist_attempts(self):
        with tempfile.TemporaryDirectory() as directory:
            wordlist = Path(directory) / "words.txt"
            wordlist.write_text("\n first-password \n\n\t\nsecond-password\n\n", encoding="utf-8")
            image = self.image(directory, wordlist)
            with patch.object(steghide, "try_extract") as extract:
                steghide.run(image)
            self.assertEqual(extract.call_args_list,
                             [call(image), call(image, "first-password"), call(image, "second-password")])

    def test_empty_wordlist_preserves_empty_and_explicit_password_attempts(self):
        with tempfile.TemporaryDirectory() as directory:
            wordlist = Path(directory) / "words.txt"
            wordlist.write_text("\n \n\t\n", encoding="utf-8")
            image = self.image(directory, wordlist, password="provided-password")
            with patch.object(steghide, "try_extract") as extract:
                steghide.run(image)
            self.assertEqual(extract.call_args_list, [call(image), call(image, "provided-password")])


if __name__ == "__main__":
    unittest.main()
