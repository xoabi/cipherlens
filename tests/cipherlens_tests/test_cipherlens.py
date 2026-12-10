"""Portable regression tests; run with unittest, without native stego tools."""

from collections import Counter
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

from cipherlens.analysis import analyze_file, entropy, png_trailer, printable_strings, signature_hints
from cipherlens.cli import collect_inputs, main


def chunk(kind, payload=b""):
    return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload))


def example_png():
    # A valid one-pixel RGB PNG. Text contains a false IEND marker.
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + chunk(b"tEXt", b"Comment\x00fake IEND marker")
            + chunk(b"IDAT", zlib.compress(b"\x00\xff\x00\x00")) + chunk(b"IEND"))


class AnalysisTests(unittest.TestCase):
    def test_entropy_known_distributions(self):
        self.assertEqual(entropy(Counter(), 0), 0)
        self.assertEqual(entropy(Counter(b"a" * 64), 64), 0)
        self.assertEqual(entropy(Counter(bytes(range(256))), 256), 8)

    def test_png_trailer_uses_chunks_not_marker_search(self):
        image = example_png()
        result = png_trailer(image + b"SECRET")
        self.assertEqual(result, {"status": "iend_found", "offset": len(image), "size_bytes": 6})
        self.assertEqual(png_trailer(image)["size_bytes"], 0)
        self.assertEqual(png_trailer(image[:-2])["status"], "incomplete_or_malformed")
        self.assertEqual(png_trailer(image[:-1] + b"\x00")["status"], "invalid_iend")

    def test_invalid_iend_size_and_unbounded_chunk(self):
        prefix = b"\x89PNG\r\n\x1a\n"
        self.assertEqual(png_trailer(prefix + chunk(b"IEND", b"junk"))["status"], "invalid_iend")
        self.assertEqual(png_trailer(prefix + b"\xff\xff\xff\xffIDAT\x00\x00\x00\x00")["status"], "incomplete_or_malformed")

    def test_signatures_and_offsets_are_bounded(self):
        matches, limited = signature_hints(b"GIF89a" + b"PK\x03\x04" * 10, limit=3)
        self.assertEqual(matches[0], {"type": "GIF89a", "offset": 0, "embedded": False})
        self.assertEqual(matches[1]["offset"], 6)
        self.assertTrue(matches[1]["embedded"])
        self.assertEqual(len(matches), 3)
        self.assertTrue(limited)

    def test_string_previews_and_offsets(self):
        strings, limited = printable_strings(b"\x00hello world\x00" + b"A" * 400, minimum=6, limit=2)
        self.assertFalse(limited)
        self.assertEqual(strings[0]["offset"], 1)
        self.assertEqual(strings[1]["length"], 400)
        self.assertEqual(len(strings[1]["text"]), 300)
        self.assertTrue(strings[1]["preview_truncated"])
        self.assertTrue(printable_strings(b"first string\x00second string", limit=1)[1])

    def test_hash_and_entropy_cover_whole_file_beyond_scan_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.bin"
            data = bytes(range(256)) * 100
            path.write_bytes(data)
            result = analyze_file(path, scan_bytes=64)
            self.assertEqual(result["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(result["entropy_bits_per_byte"], 8)
            self.assertEqual(result["size_bytes"], len(data))
            self.assertEqual(result["scanned_bytes"], 64)
            self.assertTrue(result["scan_truncated"])
            self.assertTrue(result["warnings"])

    def test_empty_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.bin"
            path.touch()
            result = analyze_file(path)
            self.assertEqual(result["sha256"], hashlib.sha256(b"").hexdigest())
            self.assertEqual(result["entropy_bits_per_byte"], 0)
            self.assertEqual(result["header_type"], "unknown")


class CliTests(unittest.TestCase):
    def invoke(self, args, quick=True):
        if quick:
            args = ["--quick"] + args
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return main(args)

    def test_reports_and_html_escaping(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "sample.png"
            path.write_bytes(example_png() + b'<script>alert("payload")</script>')
            out = root / "reports"
            self.assertEqual(self.invoke([str(path), "--out", str(out)]), 0)
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["tool"], "CipherLens")
            self.assertEqual(report["files"][0]["png_trailing"]["size_bytes"], 33)
            html = (out / "report.html").read_text(encoding="utf-8")
            self.assertNotIn('<script>', html)
            self.assertIn('&lt;script&gt;', html)

    def test_batch_continues_after_missing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "good.bin"
            path.write_bytes(b"hello world")
            out = root / "reports"
            self.assertEqual(self.invoke([str(root / "missing"), str(path), "--out", str(out)]), 1)
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(len(report["files"]), 1)
            self.assertEqual(len(report["errors"]), 1)

    def test_recursive_dedup_and_output_exclusion(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.bin").write_bytes(b"one")
            (root / "nested").mkdir()
            (root / "nested" / "b.bin").write_bytes(b"two")
            out = root / "reports"
            out.mkdir()
            (out / "old.json").write_text("{}")
            paths, errors = collect_inputs([str(root), str(root / "a.bin")], True, out)
            self.assertEqual(len(paths), 2)
            self.assertFalse(errors)
            paths, _ = collect_inputs([str(root)], False, out)
            self.assertEqual(len(paths), 1)

    def test_refuses_overwriting_report_named_input(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text("original input")
            self.assertEqual(self.invoke([str(path), "--out", directory]), 1)
            self.assertEqual(path.read_text(), "original input")

    def test_empty_directory_returns_error(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(self.invoke([directory, "--out", str(Path(directory) / "reports")]), 1)

    def test_cli_rejects_invalid_limits_and_unused_deep_options(self):
        for args in (["input", "--scan-mib", "0"], ["input", "--min-string", "-2"],
                     ["input", "--max-findings", "bad"], ["input", "--", "-meta"],
                     ["input", "--deep", "--", "-out", "elsewhere"]):
            with self.subTest(args=args), self.assertRaises(SystemExit) as result:
                self.invoke(args)
            self.assertEqual(result.exception.code, 2)

    def test_engine_gets_its_file_and_unique_output_and_flags(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            left, right = root / "left", root / "right"
            left.mkdir()
            right.mkdir()
            for folder in (left, right):
                (folder / "image.png").write_bytes(example_png())
            with patch("cipherlens.cli.load_engine") as load:
                self.assertEqual(self.invoke([str(left), str(right), "--out", str(root / "out"), "-meta"], quick=False), 0)
                calls = load.return_value.call_args_list
                self.assertEqual(len(calls), 2)
                destinations = []
                for call in calls:
                    args = call.kwargs["args"]
                    self.assertTrue(Path(args[0]).is_file())
                    self.assertEqual(args[1], "-out")
                    self.assertEqual(args[3], "-meta")
                    destinations.append(args[2])
                self.assertNotEqual(*destinations)
                self.assertEqual(load.return_value.return_value.run.call_count, 2)

    def test_engine_failure_is_recorded_and_basic_report_survives(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "input.bin"
            path.write_bytes(b"hello world")
            with patch("cipherlens.cli.load_engine") as load:
                load.return_value.return_value.run.side_effect = RuntimeError("engine failed")
                self.assertEqual(self.invoke([str(path), "--out", str(root / "out")], quick=False), 1)
            report = json.loads((root / "out" / "report.json").read_text())
            self.assertEqual(report["files"][0]["deep_analysis"]["status"], "failed")
            self.assertIn("sha256", report["files"][0])

    def test_default_runs_original_engine_and_added_analysis(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "input.png"
            path.write_bytes(example_png() + b"hidden trailer")
            with patch("cipherlens.cli.load_engine") as load:
                self.assertEqual(self.invoke([str(path), "--out", str(root / "out")], quick=False), 0)
                load.return_value.return_value.run.assert_called_once_with()
                # No selected engine options means upstream runs its automatic analysis.
                self.assertEqual(len(load.return_value.call_args.kwargs["args"]), 3)
            report = json.loads((root / "out" / "report.json").read_text())
            item = report["files"][0]
            self.assertEqual(item["deep_analysis"]["status"], "completed")
            self.assertEqual(item["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(item["png_trailing"]["size_bytes"], 14)

    def test_quick_never_loads_engine(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "input.bin"
            path.write_bytes(b"hello world")
            with patch("cipherlens.cli.load_engine", side_effect=AssertionError("engine should be skipped")) as load:
                self.assertEqual(self.invoke([str(path), "--out", str(root / "out")]), 0)
                load.assert_not_called()

    def test_missing_default_engine_fails_with_install_hint(self):
        with patch("cipherlens.cli.load_engine", side_effect=RuntimeError("Install the full engine; use --quick for triage")):
            stderr = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr), self.assertRaises(SystemExit) as result:
                main(["input.png"])
            self.assertEqual(result.exception.code, 2)
            self.assertIn("Install the full engine", stderr.getvalue())

    def test_direct_original_options_and_legacy_separator(self):
        cases = (
            ["-extractLSB", "-red", "0", "1", "-green", "2", "-blue", "0", "-password", "a b"],
            ["--deep", "--", "-extractLSB", "-red", "0", "1", "-green", "2", "-blue", "0", "-password", "a b"],
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "input.png"
            path.write_bytes(example_png())
            forwarded = []
            for options in cases:
                with patch("cipherlens.cli.load_engine") as load:
                    self.assertEqual(self.invoke([str(path), "--out", str(root / "out")] + options, quick=False), 0)
                    forwarded.append(load.return_value.call_args.kwargs["args"][3:])
            self.assertEqual(forwarded[0], forwarded[1])
            self.assertIn("-extractLSB", forwarded[0])
            self.assertEqual(forwarded[0][forwarded[0].index("-red") + 1:forwarded[0].index("-green")], ["0", "1"])
            self.assertIn("-password=a b", forwarded[0])

    def test_original_scalar_options_keep_leading_dashes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "input.png"
            path.write_bytes(example_png())
            with patch("cipherlens.cli.load_engine") as load:
                self.assertEqual(self.invoke([str(path), "--out", str(root / "out"),
                                              "-steghide", "-password=-secret", "-wordlist=-words.txt"],
                                             quick=False), 0)
                forwarded = load.return_value.call_args.kwargs["args"]
                self.assertIn("-password=-secret", forwarded)
                self.assertIn("-wordlist=-words.txt", forwarded)

    def test_quick_rejects_direct_original_options(self):
        with self.assertRaises(SystemExit) as result:
            self.invoke(["input.png", "-meta"])
        self.assertEqual(result.exception.code, 2)

    def test_metadata_alias_and_credentials_match_gui_operations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "input.png"
            path.write_bytes(example_png())
            with patch("cipherlens.cli.load_engine") as load:
                self.assertEqual(self.invoke([str(path), "--out", str(root / "out"),
                                              "-meta", "-password=known secret"], quick=False), 0)
            forwarded = load.return_value.call_args.kwargs["args"]
            for flag in ("-meta", "-exif", "-xmp", "-steghide", "-password=known secret"):
                self.assertIn(flag, forwarded)

    def test_channel_and_palette_validation(self):
        invalid = (["-red", "0"], ["-extractLSB"], ["-extractLSB", "-red", "8"],
                   ["-extractLSB", "-alpha", "-1"], ["-colorMap", "256"],
                   ["-colorMapRange", "0", "0"], ["-colorMapRange", "255", "257"],
                   ["-password=bad\x00password"])
        for options in invalid:
            with self.subTest(options=options), self.assertRaises(SystemExit) as result:
                self.invoke(["input.png"] + options, quick=False)
            self.assertEqual(result.exception.code, 2)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "palette.png"
            path.write_bytes(example_png())
            with patch("cipherlens.cli.load_engine") as load:
                self.assertEqual(self.invoke([str(path), "--out", str(root / "out"),
                                              "-colorMap", "0", "255", "-colorMapRange", "0", "256"], quick=False), 0)
            forwarded = load.return_value.call_args.kwargs["args"]
            self.assertIn("-colorMap", forwarded)
            self.assertEqual(forwarded[forwarded.index("-colorMapRange") + 1:], ["0", "256"])

    def test_progress_events_keep_two_same_named_inputs_distinct(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / folder / "image.png" for folder in ("left", "right")]
            for path, text in zip(paths, (b"FIRST IMAGE MARKER", b"SECOND IMAGE MARKER")):
                path.parent.mkdir()
                path.write_bytes(example_png() + text)
            events = root / "events.jsonl"
            with patch.dict(os.environ, {"CIPHERLENS_EVENT_FILE": str(events)}):
                self.assertEqual(self.invoke([str(p) for p in paths] + ["--out", str(root / "out")]), 0)
            records = [json.loads(line) for line in events.read_text(encoding="utf-8").splitlines()]
            starts = [event for event in records if event["event"] == "file_started"]
            self.assertEqual([event["path"] for event in starts], [str(p.resolve()) for p in paths])
            self.assertEqual([event["index"] for event in starts], [1, 2])
            self.assertEqual([event["total"] for event in starts], [2, 2])
            completed = [event for event in records if event["event"] == "file_completed"]
            self.assertEqual([event["status"] for event in completed], ["completed", "completed"])
            self.assertNotEqual(completed[0]["report"]["sha256"], completed[1]["report"]["sha256"])
            self.assertEqual(records[-1]["event"], "job_completed")
            report = json.loads((root / "out" / "report.json").read_text())
            self.assertEqual(len(report["files"]), 2)
            html = (root / "out" / "report.html").read_text(encoding="utf-8")
            self.assertIn("FIRST IMAGE MARKER", html)
            self.assertIn("SECOND IMAGE MARKER", html)

    def test_batch_restores_working_directory_after_native_failure(self):
        original = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / name for name in ("first.png", "second.png")]
            for path in paths:
                path.write_bytes(example_png())
            (root / "native-cwd").mkdir()
            calls = []

            def run_engine():
                calls.append(Path.cwd())
                os.chdir(str(root / "native-cwd"))
                if len(calls) == 1:
                    raise RuntimeError("native extraction failed after chdir")

            events = root / "events.jsonl"
            try:
                os.chdir(root)
                workspace = Path.cwd()
                with patch("cipherlens.cli.load_engine") as load, patch.dict(os.environ, {"CIPHERLENS_EVENT_FILE": str(events)}):
                    load.return_value.return_value.run.side_effect = run_engine
                    self.assertEqual(self.invoke([str(p) for p in paths] + ["--out", "out"], quick=False), 1)
                self.assertEqual(Path.cwd(), workspace)
                self.assertEqual(calls, [workspace, workspace])
                report = json.loads((root / "out" / "report.json").read_text())
                self.assertEqual([f["deep_analysis"]["status"] for f in report["files"]], ["failed", "completed"])
                self.assertIn("output", report["files"][0]["deep_analysis"])
                completed = [json.loads(line) for line in events.read_text().splitlines() if json.loads(line)["event"] == "file_completed"]
                self.assertEqual([event["status"] for event in completed], ["failed", "completed"])
                self.assertEqual([event["index"] for event in completed], [1, 2])
            finally:
                os.chdir(str(original))

    def test_progress_reports_a_triage_failure_and_continues(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / name for name in ("first.bin", "second.bin")]
            for path in paths:
                path.write_bytes(b"readable sample")
            events = root / "events.jsonl"

            def scan(path, *args):
                if path.name == "first.bin":
                    raise OSError("input became unreadable")
                return analyze_file(path, *args)

            with patch("cipherlens.cli.analyze_file", side_effect=scan), patch.dict(os.environ, {"CIPHERLENS_EVENT_FILE": str(events)}):
                self.assertEqual(self.invoke([str(p) for p in paths] + ["--out", str(root / "out")]), 1)
            records = [json.loads(line) for line in events.read_text().splitlines()]
            completed = [record for record in records if record["event"] == "file_completed"]
            self.assertEqual([event["status"] for event in completed], ["failed", "completed"])
            self.assertNotIn("report", completed[0])
            self.assertIn("unreadable", completed[0]["error"])
            self.assertEqual(records[-1]["status"], "failed")

    def test_optional_progress_cannot_overwrite_evidence_or_break_analysis(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "evidence.bin"
            original = b"original evidence bytes"
            path.write_bytes(original)
            for event_path in (path, root / "missing-directory" / "events.jsonl", root / "out" / "report.json"):
                with self.subTest(event_path=event_path), patch.dict(os.environ, {"CIPHERLENS_EVENT_FILE": str(event_path)}):
                    self.assertEqual(self.invoke([str(path), "--out", str(root / "out")]), 0)
                    self.assertEqual(path.read_bytes(), original)

    def test_module_command_without_optional_dependencies(self):
        result = subprocess.run([sys.executable, "-m", "cipherlens", "--version"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("CipherLens 1.0.0", result.stdout)


if __name__ == "__main__":
    unittest.main()
