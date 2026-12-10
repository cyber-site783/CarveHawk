"""Tests for the CarveHawk signature database."""

import unittest

from carvehawk.signatures import (
    BUILTIN_SIGNATURES,
    find_all_headers,
    get_signature,
    list_signatures,
)

EXPECTED_TYPES = {"JPEG", "PNG", "GIF", "GIF87", "BMP", "PDF", "ZIP",
                  "TAR", "GZIP", "MP3", "MP3_ID3", "WAV", "SQLite",
                  "ELF", "PE", "TXT"}


class TestSignatureDatabase(unittest.TestCase):
    def test_all_expected_types_present(self):
        names = {sig.name for sig in BUILTIN_SIGNATURES}
        self.assertEqual(names, EXPECTED_TYPES)

    def test_at_least_14_signatures(self):
        self.assertGreaterEqual(len(BUILTIN_SIGNATURES), 14)

    def test_every_signature_has_name_extension_header_or_text(self):
        for sig in BUILTIN_SIGNATURES:
            self.assertTrue(sig.name)
            self.assertTrue(sig.extension)
            self.assertTrue(sig.description)
            self.assertGreater(sig.max_size, 0)
            if sig.end_mode != "text_run":
                self.assertTrue(sig.header, sig.name)

    def test_footer_signatures_have_footer(self):
        for sig in BUILTIN_SIGNATURES:
            if sig.end_mode == "footer":
                self.assertIsNotNone(sig.footer, sig.name)
                self.assertTrue(len(sig.footer) > 0)

    def test_get_signature_known(self):
        sig = get_signature("jpeg")
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "jpg")

    def test_get_signature_unknown_returns_none(self):
        self.assertIsNone(get_signature("DOESNOTEXIST"))

    def test_list_signatures_returns_copy(self):
        first = list_signatures()
        first.pop()
        self.assertEqual(len(list_signatures()), len(BUILTIN_SIGNATURES))

    def test_zip_note_mentions_office_formats(self):
        sig = get_signature("ZIP")
        self.assertIn("DOCX", sig.notes)

    def test_find_all_headers_jpeg(self):
        data = b"\x00\xff\xd8\xff\x11\x22\xff\xd8\xff\x33"
        sig = get_signature("JPEG")
        self.assertEqual(find_all_headers(data, sig), [1, 6])

    def test_find_all_headers_none_found(self):
        sig = get_signature("PNG")
        self.assertEqual(find_all_headers(b"nothing here", sig), [])

    def test_find_all_headers_tar_reports_block_start(self):
        # 'ustar' sits at offset 257 inside the 512-byte header block.
        block = bytearray(512)
        block[257:262] = b"ustar"
        sig = get_signature("TAR")
        self.assertEqual(find_all_headers(bytes(block), sig), [0])

    def test_tar_header_offset_is_257(self):
        self.assertEqual(get_signature("TAR").header_offset, 257)


if __name__ == "__main__":
    unittest.main()
