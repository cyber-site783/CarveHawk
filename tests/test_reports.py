"""Tests for CarveHawk reports (text, JSON, HTML)."""

import json
import unittest

from carvehawk.carver import CarvedFile
from carvehawk.reports import (
    build_report_data,
    render_html_report,
    render_json_report,
    render_text_report,
)


def _report():
    files = [
        CarvedFile(offset=0, filename="00000000_001.jpg", file_type="JPEG",
                   extension="jpg", size=250, sha256="c" * 64,
                   status="COMPLETE", entropy=4.2, entropy_flag="LOW",
                   end_reason="footer found", data=b""),
        CarvedFile(offset=1000, filename="00001000_002.jpg", file_type="JPEG",
                   extension="jpg", size=120, sha256="d" * 64,
                   status="TRUNCATED", entropy=7.9, entropy_flag="HIGH",
                   end_reason="footer not found", data=b""),
    ]
    return build_report_data("disk.img", "e" * 64, 4096,
                             "2026-12-10T00:00:00+00:00",
                             "2026-12-10T00:00:01+00:00", files)


class TestReportData(unittest.TestCase):
    def test_summary_counts(self):
        report = _report()
        self.assertEqual(report["carve"]["files_carved"], 2)
        self.assertEqual(report["carve"]["files_complete"], 1)
        self.assertEqual(report["carve"]["files_truncated"], 1)
        self.assertEqual(report["carve"]["files_high_entropy"], 1)

    def test_files_do_not_include_raw_bytes(self):
        report = _report()
        for item in report["files"]:
            self.assertNotIn("data", item)

    def test_note_explains_truncated(self):
        self.assertIn("TRUNCATED", _report()["note"])


class TestTextReport(unittest.TestCase):
    def test_contains_image_hash_and_files(self):
        text = render_text_report(_report())
        self.assertIn("e" * 64, text)
        self.assertIn("JPEG", text)
        self.assertIn("TRUNCATED", text)
        self.assertIn("CarveHawk", text)

    def test_contains_summary_line(self):
        text = render_text_report(_report())
        self.assertIn("Files carved : 2", text)


class TestJsonReport(unittest.TestCase):
    def test_valid_json_round_trip(self):
        text = render_json_report(_report())
        loaded = json.loads(text)
        self.assertEqual(loaded["tool"], "CarveHawk")
        self.assertEqual(len(loaded["files"]), 2)


class TestHtmlReport(unittest.TestCase):
    def test_contains_table_and_statuses(self):
        page = render_html_report(_report())
        self.assertIn("<table>", page)
        self.assertIn("COMPLETE", page)
        self.assertIn("TRUNCATED", page)
        self.assertIn("c" * 64, page)

    def test_html_escapes_file_paths(self):
        report = _report()
        report["image"]["path"] = "a<b>&\"disk.img"
        page = render_html_report(report)
        self.assertNotIn("a<b>", page)
        self.assertIn("a&lt;b&gt;", page)


if __name__ == "__main__":
    unittest.main()
