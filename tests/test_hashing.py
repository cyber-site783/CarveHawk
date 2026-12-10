"""Tests for hashing, custody logs, entropy and the timeline."""

import csv
import json
import os
import tempfile
import unittest

from carvehawk.entropy import (
    entropy_flag,
    is_mostly_printable,
    shannon_entropy,
)
from carvehawk.hashing import (
    build_custody_record,
    sha256_bytes,
    sha256_file,
    utc_now,
    write_custody_csv,
    write_custody_json,
)
from carvehawk.timeline import build_timeline_rows, write_timeline_csv
from carvehawk.carver import CarvedFile


def _fake_file(offset, file_type, status="COMPLETE", entropy=3.0):
    return CarvedFile(
        offset=offset, filename="%08d_001.bin" % offset,
        file_type=file_type, extension="bin", size=100,
        sha256="a" * 64, status=status, entropy=entropy,
        entropy_flag=entropy_flag(entropy), end_reason="test", data=b"x" * 100)


class TestHashing(unittest.TestCase):
    def test_sha256_bytes_known_value(self):
        self.assertEqual(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_sha256_file_matches_bytes(self):
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(b"booking data 123")
            path = handle.name
        try:
            digest, size = sha256_file(path)
            self.assertEqual(digest, sha256_bytes(b"booking data 123"))
            self.assertEqual(size, 16)
        finally:
            os.unlink(path)

    def test_utc_now_is_iso_format(self):
        stamp = utc_now()
        self.assertIn("T", stamp)
        self.assertTrue(stamp.endswith("+00:00"))


class TestCustodyLog(unittest.TestCase):
    def _record(self):
        files = [_fake_file(0, "JPEG").to_dict(),
                 _fake_file(500, "PDF", status="TRUNCATED").to_dict()]
        return build_custody_record("disk.img", "b" * 64, 12345,
                                    "2026-12-10T00:00:00+00:00",
                                    "2026-12-10T00:00:01+00:00", files)

    def test_record_counts(self):
        record = self._record()
        self.assertEqual(record["carve"]["files_carved"], 2)
        self.assertEqual(record["carve"]["files_complete"], 1)
        self.assertEqual(record["carve"]["files_truncated"], 1)
        self.assertEqual(record["image"]["sha256"], "b" * 64)
        self.assertEqual(record["tool"], "CarveHawk")

    def test_write_and_read_json(self):
        record = self._record()
        with tempfile.NamedTemporaryFile(delete=False, suffix=".json") as h:
            path = h.name
        try:
            write_custody_json(record, path)
            with open(path, encoding="utf-8") as handle:
                loaded = json.load(handle)
            self.assertEqual(loaded["image"]["size_bytes"], 12345)
        finally:
            os.unlink(path)

    def test_write_csv_rows(self):
        record = self._record()
        with tempfile.NamedTemporaryFile(delete=False, suffix=".csv") as h:
            path = h.name
        try:
            write_custody_csv(record, path)
            with open(path, newline="", encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["type"], "JPEG")
            self.assertEqual(rows[1]["status"], "TRUNCATED")
        finally:
            os.unlink(path)


class TestEntropy(unittest.TestCase):
    def test_zero_entropy_for_uniform_data(self):
        self.assertAlmostEqual(shannon_entropy(b"\x00" * 1000), 0.0)

    def test_entropy_of_random_data_is_high(self):
        import random
        data = random.Random(1).randbytes(10000)
        self.assertGreater(shannon_entropy(data), 7.9)

    def test_entropy_of_text_is_low(self):
        text = (b"The quick brown fox jumps over the lazy dog. " * 100)
        self.assertLess(shannon_entropy(text), 5.0)

    def test_entropy_flag_thresholds(self):
        self.assertEqual(entropy_flag(7.9), "HIGH")
        self.assertEqual(entropy_flag(7.0), "MEDIUM")
        self.assertEqual(entropy_flag(3.0), "LOW")

    def test_is_mostly_printable(self):
        self.assertTrue(is_mostly_printable(b"hello world\n" * 50))
        self.assertFalse(is_mostly_printable(bytes(range(256)) * 20))


class TestTimeline(unittest.TestCase):
    def test_rows_sorted_by_offset(self):
        files = [_fake_file(900, "PDF"), _fake_file(100, "JPEG")]
        rows = build_timeline_rows(files)
        self.assertEqual([r["offset"] for r in rows], [100, 900])

    def test_write_timeline_csv(self):
        rows = build_timeline_rows([_fake_file(0, "JPEG")])
        with tempfile.NamedTemporaryFile(delete=False, suffix=".csv") as h:
            path = h.name
        try:
            write_timeline_csv(rows, path)
            with open(path, newline="", encoding="utf-8") as handle:
                loaded = list(csv.DictReader(handle))
            self.assertEqual(loaded[0]["type"], "JPEG")
            self.assertEqual(loaded[0]["sha256"], "a" * 64)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
