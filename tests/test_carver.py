"""Tests for the CarveHawk carving engine.

Synthetic blobs are built in-test (small, exact, and fast) so each
carver path is exercised without a real disk image.
"""

import gzip
import io
import os
import struct
import tempfile
import unittest
import zipfile

from carvehawk.carver import Carver
from carvehawk.demo import (
    _bmp,
    _elf,
    _gif,
    _jpeg,
    _mp3_frames,
    _pdf,
    _pe,
    _png_1x1,
    _sqlite,
    _tar_with_file,
    _text_file,
    _wav,
    _zip_with_note,
)
from carvehawk.signatures import get_signature


def carve_bytes(blob: bytes, include_text: bool = True):
    """Carve a bytes object through a temporary file."""
    with tempfile.NamedTemporaryFile(delete=False) as handle:
        handle.write(blob)
        path = handle.name
    try:
        with Carver(path, include_text=include_text) as carver:
            return carver.carve()
    finally:
        os.unlink(path)


class TestFooterCarving(unittest.TestCase):
    def test_jpeg_complete(self):
        blob = _jpeg()
        found = carve_bytes(b"\x00" * 100 + blob + b"\x00" * 100)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].file_type, "JPEG")
        self.assertEqual(found[0].status, "COMPLETE")
        self.assertEqual(found[0].data, blob)
        self.assertEqual(found[0].offset, 100)

    def test_jpeg_truncated_without_footer(self):
        blob = b"\xff\xd8\xff\xe0" + bytes([0x42]) * 100  # no FFD9
        found = carve_bytes(blob)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].status, "TRUNCATED")
        self.assertIn("footer", found[0].end_reason)

    def test_png_complete_and_valid(self):
        blob = _png_1x1()
        found = carve_bytes(blob)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].file_type, "PNG")
        self.assertEqual(found[0].status, "COMPLETE")
        self.assertEqual(found[0].data, blob)

    def test_pdf_complete(self):
        blob = _pdf()
        found = carve_bytes(blob)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].file_type, "PDF")
        self.assertEqual(found[0].status, "COMPLETE")

    def test_pdf_truncated_without_eof(self):
        blob = b"%PDF-1.4\nsome content but no end marker\n"
        found = carve_bytes(blob, include_text=False)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].status, "TRUNCATED")

    def test_gif_complete(self):
        blob = _gif()
        found = carve_bytes(blob)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].file_type, "GIF")
        self.assertEqual(found[0].status, "COMPLETE")

    def test_zip_complete(self):
        blob = _zip_with_note()
        found = carve_bytes(blob)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].file_type, "ZIP")
        self.assertEqual(found[0].status, "COMPLETE")
        self.assertEqual(found[0].data, blob)

    def test_zip_hash_matches_original(self):
        import hashlib
        blob = _zip_with_note()
        found = carve_bytes(blob)
        self.assertEqual(found[0].sha256, hashlib.sha256(blob).hexdigest())


class TestSizeFieldCarving(unittest.TestCase):
    def test_bmp_complete(self):
        blob = _bmp()
        found = carve_bytes(blob)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].file_type, "BMP")
        self.assertEqual(found[0].status, "COMPLETE")
        self.assertEqual(found[0].size, 354)

    def test_wav_complete(self):
        blob = _wav()
        found = carve_bytes(blob)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].file_type, "WAV")
        self.assertEqual(found[0].status, "COMPLETE")
        self.assertEqual(found[0].size, len(blob))

    def test_sqlite_complete(self):
        blob = _sqlite()
        found = carve_bytes(blob)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].file_type, "SQLite")
        self.assertEqual(found[0].status, "COMPLETE")
        self.assertEqual(found[0].size, 3072)

    def test_pe_complete(self):
        blob = _pe()
        found = carve_bytes(blob)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].file_type, "PE")
        self.assertEqual(found[0].status, "COMPLETE")
        self.assertEqual(found[0].size, 512)

    def test_bmp_bad_size_field_is_skipped(self):
        # "BM" is only 2 bytes, so a bad size field means this was a
        # chance hit in random data, not a real BMP: it is skipped.
        blob = bytearray(_bmp())
        struct.pack_into("<I", blob, 2, 10)  # impossible size (< 54)
        found = carve_bytes(bytes(blob))
        self.assertEqual(found, [])


class TestStreamAndStructureCarving(unittest.TestCase):
    def test_gzip_complete(self):
        blob = gzip.compress(b"hello world, booking data\n" * 10)
        found = carve_bytes(blob)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].file_type, "GZIP")
        self.assertEqual(found[0].status, "COMPLETE")
        self.assertEqual(found[0].data, blob)

    def test_gzip_truncated_stream(self):
        blob = gzip.compress(b"some data here")[:-5]  # cut off the tail
        found = carve_bytes(blob)
        self.assertEqual(found[0].file_type, "GZIP")
        self.assertEqual(found[0].status, "TRUNCATED")

    def test_tar_complete(self):
        blob = _tar_with_file()
        found = carve_bytes(blob)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].file_type, "TAR")
        self.assertEqual(found[0].status, "COMPLETE")
        self.assertEqual(found[0].data, blob)

    def test_elf_complete(self):
        blob = _elf()
        found = carve_bytes(blob)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].file_type, "ELF")
        self.assertEqual(found[0].status, "COMPLETE")
        self.assertEqual(found[0].size, 192)

    def test_mp3_complete(self):
        blob = _mp3_frames()
        found = carve_bytes(blob)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].file_type, "MP3")
        self.assertEqual(found[0].status, "COMPLETE")
        self.assertEqual(found[0].size, 4 * 417)

    def test_mp3_single_frame_is_skipped(self):
        # A lone frame sync is weak evidence (it occurs by chance in
        # random data), so the candidate is skipped, not reported.
        blob = b"\xff\xfb\x90\x00" + bytes(413)  # only one frame
        found = carve_bytes(blob)
        self.assertEqual(found, [])


class TestTextAndOverlap(unittest.TestCase):
    def test_text_run_carved(self):
        blob = _text_file()
        found = carve_bytes(b"\x00" + blob + b"\x00")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].file_type, "TXT")
        self.assertEqual(found[0].status, "COMPLETE")
        self.assertEqual(found[0].data, blob)

    def test_short_text_run_ignored(self):
        blob = b"short printable run\n"
        found = carve_bytes(blob)
        self.assertEqual(found, [])

    def test_no_text_flag_skips_text(self):
        found = carve_bytes(_text_file(), include_text=False)
        self.assertEqual(found, [])

    def test_empty_image_finds_nothing(self):
        self.assertEqual(carve_bytes(b""), [])

    def test_random_bytes_find_nothing(self):
        import random
        blob = random.Random(7).randbytes(4096)
        self.assertEqual(carve_bytes(blob), [])

    def test_header_inside_carved_file_is_skipped(self):
        # A JPEG header hidden inside a ZIP must not be carved twice.
        inner_jpeg = _jpeg()
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("hidden.jpg", inner_jpeg)
        found = carve_bytes(buffer.getvalue())
        types = [f.file_type for f in found]
        self.assertEqual(types, ["ZIP"])

    def test_files_returned_in_offset_order(self):
        blob = _pdf() + b"\x00" * 64 + _jpeg() + b"\x00" * 64 + _png_1x1()
        found = carve_bytes(blob)
        offsets = [f.offset for f in found]
        self.assertEqual(offsets, sorted(offsets))
        self.assertEqual([f.file_type for f in found],
                         ["PDF", "JPEG", "PNG"])

    def test_filenames_are_offset_prefixed(self):
        found = carve_bytes(_jpeg())
        self.assertTrue(found[0].filename.startswith("00000000_"))
        self.assertTrue(found[0].filename.endswith(".jpg"))


if __name__ == "__main__":
    unittest.main()
