"""Tests for CarveHawk config loading and the CLI."""

import json
import os
import tempfile
import unittest

from carvehawk.cli import _parse_max_size, build_parser, main
from carvehawk.config import load_config, merge_signatures
from carvehawk.demo import _jpeg, build_demo_image, verify_carve
from carvehawk.signatures import get_signature, list_signatures


class TestConfig(unittest.TestCase):
    def _write_config(self, data):
        handle = tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False, encoding="utf-8")
        json.dump(data, handle)
        handle.close()
        return handle.name

    def test_load_custom_signature(self):
        path = self._write_config({"signatures": [{
            "name": "MYFORMAT", "extension": "myf",
            "header_hex": "4D 59 46 00", "footer_hex": "45 4E 44 00",
            "max_size": 1024, "description": "My format"}]})
        try:
            sigs = load_config(path)
            self.assertEqual(len(sigs), 1)
            self.assertEqual(sigs[0].header, b"MYF\x00")
            self.assertEqual(sigs[0].footer, b"END\x00")
            self.assertEqual(sigs[0].max_size, 1024)
        finally:
            os.unlink(path)

    def test_load_config_missing_signatures_key(self):
        path = self._write_config({"other": []})
        try:
            with self.assertRaises(ValueError):
                load_config(path)
        finally:
            os.unlink(path)

    def test_load_config_bad_hex(self):
        path = self._write_config({"signatures": [{
            "name": "BAD", "extension": "bad",
            "header_hex": "ZZZZ"}]})
        try:
            with self.assertRaises(ValueError):
                load_config(path)
        finally:
            os.unlink(path)

    def test_merge_replaces_same_name(self):
        custom = load_config(self._write_config({"signatures": [{
            "name": "JPEG", "extension": "jpg",
            "header_hex": "FFD8FF", "footer_hex": "FFD9",
            "max_size": 123}]}))
        merged = merge_signatures(list_signatures(), custom)
        jpeg = [s for s in merged if s.name == "JPEG"][0]
        self.assertEqual(jpeg.max_size, 123)
        self.assertEqual(len(merged), len(list_signatures()))


class TestCliParsing(unittest.TestCase):
    def test_parse_max_size(self):
        self.assertEqual(_parse_max_size("10M"), 10 * 1024 * 1024)
        self.assertEqual(_parse_max_size("512K"), 512 * 1024)
        self.assertEqual(_parse_max_size("2048"), 2048)

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as ctx:
            main(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_no_args_prints_help(self):
        self.assertEqual(main([]), 0)

    def test_hash_missing_file_returns_2(self):
        self.assertEqual(main(["hash", "/no/such/file.img"]), 2)

    def test_carve_missing_file_returns_2(self):
        self.assertEqual(main(["carve", "/no/such/file.img"]), 2)

    def test_hash_subcommand(self):
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(b"abc")
            path = handle.name
        try:
            self.assertEqual(main(["hash", path]), 0)
        finally:
            os.unlink(path)


class TestCliCarveEndToEnd(unittest.TestCase):
    def test_carve_demo_jpeg_writes_all_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = os.path.join(tmp, "test.img")
            with open(image, "wb") as handle:
                handle.write(b"\x00" * 64 + _jpeg() + b"\x00" * 64)
            outdir = os.path.join(tmp, "out")
            code = main(["carve", image, "-o", outdir])
            self.assertEqual(code, 0)
            for name in ("report.txt", "report.json", "report.html",
                         "timeline.csv", "custody.json", "custody.csv"):
                self.assertTrue(os.path.exists(os.path.join(outdir, name)),
                                name)
            carved = os.listdir(os.path.join(outdir, "carved"))
            self.assertEqual(len(carved), 1)
            self.assertTrue(carved[0].endswith(".jpg"))


class TestDemoVerify(unittest.TestCase):
    def test_verify_passes_on_matching_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = os.path.join(tmp, "demo.img")
            expected = build_demo_image(image)
            outdir = os.path.join(tmp, "out")
            code = main(["carve", image, "-o", outdir])
            self.assertEqual(code, 0)
            expected_path = os.path.join(tmp, "expected.json")
            self.assertEqual(
                verify_carve(outdir, expected_path), 0)

    def test_verify_fails_on_wrong_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = os.path.join(tmp, "demo.img")
            build_demo_image(image)
            outdir = os.path.join(tmp, "out")
            self.assertEqual(main(["carve", image, "-o", outdir]), 0)
            expected_path = os.path.join(tmp, "expected.json")
            with open(expected_path, encoding="utf-8") as handle:
                expected = json.load(handle)
            expected["files"][0]["sha256"] = "0" * 64
            with open(expected_path, "w", encoding="utf-8") as handle:
                json.dump(expected, handle)
            self.assertEqual(verify_carve(outdir, expected_path), 1)


if __name__ == "__main__":
    unittest.main()
