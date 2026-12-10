"""Explicit native-engine feature smoke tests; not part of portable CI discovery.

Run from the project root in an environment with the full native dependencies:
    .venv-linux/bin/python tests/native_smoke.py

All images, wordlists, embedded payloads and outputs are temporary fixtures. The
tests invoke the real CipherLens CLI and native utilities, rather than mocking
extraction. Missing dependencies are reported as skips, never as passing tests.
"""

import hashlib
import io
import json
import os
from pathlib import Path
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
import zipfile


REPOSITORY = Path(__file__).resolve().parents[1]
COMMAND_TIMEOUT = 60
sys.path.insert(0, str(REPOSITORY))


class NativeFeatureSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.name != "posix":
            raise unittest.SkipTest("Native feature smoke tests require Linux/WSL or supported macOS")
        try:
            from PIL import Image
            from cipherlens.cli import load_engine
            load_engine()
            import libxmp.utils  # Native Exempi is needed by the original handlers.
        except Exception as error:
            raise unittest.SkipTest("Original Python/native-library dependencies unavailable: " + str(error))
        cls.Image = Image

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="cipherlens-native-smoke-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def require_tools(self, *names):
        missing = [name for name in names if shutil.which(name) is None]
        if missing:
            self.skipTest("Required native tools unavailable: " + ", ".join(missing))

    def command(self, arguments):
        environment = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
        environment["PYTHONPATH"] = str(REPOSITORY) + os.pathsep + environment.get("PYTHONPATH", "")
        # A monitoring variable inherited from a development server must not
        # append smoke-test events to a real analysis job.
        environment.pop("CIPHERLENS_EVENT_FILE", None)
        process = subprocess.Popen([str(item) for item in arguments], cwd=self.root,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                                   errors="replace", env=environment, start_new_session=True)
        try:
            output, _ = process.communicate(timeout=COMMAND_TIMEOUT)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            output, _ = process.communicate()
            self.fail(f"Command exceeded {COMMAND_TIMEOUT}s: {arguments!r}\n{output[-5000:]}")
        self.assertEqual(process.returncode, 0,
                         f"Command failed ({process.returncode}): {arguments!r}\n{output[-5000:]}")
        return output

    def rgb_fixture(self, name, seed=17, size=(24, 24)):
        rng = random.Random(seed)
        pixels = bytes(rng.getrandbits(8) for _ in range(size[0] * size[1] * 3))
        image = self.Image.frombytes("RGB", size, pixels)
        path = self.root / name
        image.save(path)
        return path

    def run_cipherlens(self, inputs, flags=(), label="analysis"):
        inputs = [Path(path) for path in inputs]
        original_hashes = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs}
        output_directory = self.root / label
        output = self.command([sys.executable, "-u", "-m", "cipherlens"] + inputs
                              + ["--out", output_directory] + list(flags))
        report = json.loads((output_directory / "report.json").read_text(encoding="utf-8"))
        self.assertTrue((output_directory / "report.html").is_file())
        self.assertEqual(report["tool"], "CipherLens")
        self.assertEqual(report["errors"], [], output[-5000:])
        self.assertEqual(len(report["files"]), len(inputs))
        for path, expected_hash in original_hashes.items():
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected_hash,
                             "Analysis modified an input fixture")
            item = next(item for item in report["files"] if Path(item["path"]) == path)
            self.assertEqual(item["sha256"], expected_hash)
            self.assertIn("entropy_bits_per_byte", item)
            self.assertIn("strings", item)
            self.assertIn("signature_hints", item)
            if "--quick" not in flags:
                self.assertEqual(item["deep_analysis"]["status"], "completed")
        return report, output_directory, output

    def native_output(self, item):
        directory = Path(item["deep_analysis"]["output"])
        self.assertTrue(directory.is_dir())
        return directory

    def test_default_full_batch_and_explicit_quick_reports(self):
        self.require_tools("exiftool", "7z", "foremost", "steghide")
        first = self.rgb_fixture("first.png", seed=17)
        second = self.rgb_fixture("second.png", seed=29)
        full, _, _ = self.run_cipherlens([first, second], label="full-batch")
        directories = [self.native_output(item) for item in full["files"]]
        self.assertNotEqual(*directories)
        self.assertNotEqual(full["files"][0]["sha256"], full["files"][1]["sha256"])
        for directory in directories:
            self.assertEqual(len(list(directory.glob("*.png"))), 50,
                             "RGB automatic analysis should create the expected transformation views")
            self.assertTrue((directory / "exif").is_dir())
        quick, quick_directory, _ = self.run_cipherlens(
            [first, second], ["--quick", "--scan-mib", "1", "--min-string", "8", "--max-findings", "5"],
            label="quick-batch")
        self.assertFalse((quick_directory / "deep").exists())
        for full_item, quick_item in zip(full["files"], quick["files"]):
            self.assertNotIn("deep_analysis", quick_item)
            self.assertEqual(full_item["sha256"], quick_item["sha256"])
            self.assertEqual(full_item["entropy_bits_per_byte"], quick_item["entropy_bits_per_byte"])
            self.assertLessEqual(len(quick_item["strings"]), 5)
            self.assertLessEqual(len(quick_item["signature_hints"]), 5)

    def test_selected_red_lsb_recovers_known_bytes(self):
        payload = b"CIPHERLENS_LSB"
        image = self.Image.new("RGB", (24, 24), (42, 74, 118))
        pixels = image.load()
        bits = "".join(f"{byte:08b}" for byte in payload)
        for index, bit in enumerate(bits):
            y, x = divmod(index, image.width)
            red, green, blue = pixels[x, y]
            pixels[x, y] = ((red & 0xFE) | int(bit), green, blue)
        source = self.root / "red-lsb.png"
        image.save(source)
        report, _, _ = self.run_cipherlens([source], ["-extractLSB", "-red", "0"])
        extracted = (self.native_output(report["files"][0]) / "LSBExtracted.bin").read_bytes()
        self.assertEqual(extracted, payload + bytes(24 * 24 // 8 - len(payload)))

    def test_metadata_alias_reads_known_exif_tag(self):
        self.require_tools("exiftool")
        source = self.root / "tagged.jpg"
        metadata = self.Image.Exif()
        metadata[271] = "CipherLens Native Fixture"
        metadata[270] = "cipherlens-native-smoke-metadata"
        self.Image.new("RGB", (24, 24), (18, 122, 207)).save(source, exif=metadata)
        report, _, logs = self.run_cipherlens([source], ["-meta", "-debug"])
        directory = self.native_output(report["files"][0])
        self.assertEqual((directory / "exif" / "make").read_text(), "CipherLens Native Fixture")
        self.assertEqual((directory / "exif" / "imagedescription").read_text(),
                         "cipherlens-native-smoke-metadata")
        self.assertIn("CipherLens Native Fixture", logs)

    def test_two_frame_gif_produces_two_distinct_frames(self):
        source = self.root / "two-frames.gif"
        colors = [(220, 25, 30), (20, 60, 210)]
        frames = [self.Image.new("RGB", (24, 24), color) for color in colors]
        frames[0].save(source, save_all=True, append_images=frames[1:],
                       duration=100, loop=0, disposal=2, optimize=False)
        report, _, _ = self.run_cipherlens([source], ["-extract_frames"])
        outputs = sorted(self.native_output(report["files"][0]).glob("*_frame_*.gif"))
        self.assertEqual(len(outputs), 2)
        recovered = []
        for path in outputs:
            with self.Image.open(path) as image:
                self.assertEqual(image.size, (24, 24))
                recovered.append(image.convert("RGB").getpixel((12, 12)))
        self.assertEqual(recovered, colors)

    def test_palette_indexes_and_range_work_together(self):
        source = self.root / "palette.png"
        image = self.Image.new("P", (8, 8))
        palette = [0] * 768
        palette[:12] = [255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255]
        image.putpalette(palette)
        indexes = [(x // 2 + y // 2) % 4 for y in range(8) for x in range(8)]
        image.putdata(indexes)
        image.save(source)
        report, _, _ = self.run_cipherlens(
            [source], ["-colorMap", "0", "1", "-colorMapRange", "0", "2"])
        outputs = sorted(self.native_output(report["files"][0]).glob("palette.png_*.png"))
        self.assertEqual([path.name for path in outputs], ["palette.png_0.png", "palette.png_1.png"])
        expected = [(0, 0, 0) if index in (0, 1) else (255, 255, 255) for index in indexes]
        for path in outputs:
            with self.Image.open(path) as result:
                rgb = result.convert("RGB")
                actual = [rgb.getpixel((x, y)) for y in range(rgb.height) for x in range(rgb.width)]
                self.assertEqual(actual, expected)

    def test_appended_zip_is_detected_and_known_message_recovered(self):
        self.require_tools("7z", "foremost")
        source = self.rgb_fixture("appended-zip.png")
        payload = b"CipherLens native smoke ZIP recovery\n"
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as zipped:
            info = zipfile.ZipInfo("message.txt", date_time=(2020, 1, 1, 0, 0, 0))
            zipped.writestr(info, payload)
        trailer = archive.getvalue()
        source.write_bytes(source.read_bytes() + trailer)
        report, _, _ = self.run_cipherlens([source], ["-trailing", "-carve"])
        item = report["files"][0]
        self.assertEqual(item["png_trailing"]["size_bytes"], len(trailer))
        directory = self.native_output(item)
        self.assertEqual((directory / "trailing_data.bin").read_bytes(), trailer)
        recovered = [path for path in directory.rglob("message.txt") if path.is_file()]
        self.assertTrue(recovered, "The controlled appended ZIP's message.txt was not recovered")
        self.assertTrue(any(path.read_bytes() == payload for path in recovered))

    def test_steghide_password_and_wordlist_recover_known_payload(self):
        self.require_tools("steghide")
        cover = self.rgb_fixture("cover.png", seed=47, size=(256, 256))
        jpeg = self.root / "cover.jpg"
        with self.Image.open(cover) as image:
            image.save(jpeg, quality=92, subsampling=0)
        secret = self.root / "secret.txt"
        payload = b"CipherLens native smoke Steghide recovery\n"
        secret.write_bytes(payload)
        protected = self.root / "protected.jpg"
        password = "-native-smoke-pass"
        self.command(["steghide", "embed", "-cf", jpeg, "-ef", secret, "-sf", protected,
                      "-p", password, "-f"])
        words = self.root / "words.txt"
        words.write_text("\nwrong-password\n\n" + password + "\n\n", encoding="utf-8")
        for name, flags in (("password", ["-password=" + password]),
                            ("wordlist", ["-wordlist", words])):
            with self.subTest(method=name):
                report, _, _ = self.run_cipherlens([protected], flags, label="steghide-" + name)
                candidates = self.native_output(report["files"][0]).glob("steghide_*.bin")
                self.assertTrue(any(path.read_bytes() == payload for path in candidates),
                                "Steghide did not recover the controlled payload using " + name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
