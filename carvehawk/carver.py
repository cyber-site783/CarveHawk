"""The carving engine of CarveHawk.

The engine memory-maps the source image, finds every known header,
and carves each file in offset order. A header that falls inside a
file already carved is skipped, so a ZIP stored inside another file
is not carved twice. Every carved file is reported as COMPLETE when
its real end was found (footer, size field, stream end, or structure)
and TRUNCATED when the end could not be found before the size cap or
the end of the image.
"""

import mmap
import os
import re
import struct
import zlib
from dataclasses import dataclass, field

from .entropy import shannon_entropy, entropy_flag
from .hashing import sha256_bytes
from .signatures import (
    PRINTABLE,
    TEXT_MIN_RUN,
    Signature,
    find_all_headers,
    list_signatures,
)

# Printable-run pattern: at least TEXT_MIN_RUN printable bytes.
_TEXT_RUN_RE = re.compile(rb"[\x09\x0a\x0d\x20-\x7e]{%d,}" % TEXT_MIN_RUN)


class NotAFile(Exception):
    """Raised when a header turns out not to be a real file.

    Two-byte magic values (MZ, BM) and a lone MP3 frame sync occur by
    chance in random data. When the structure check fails for such a
    weak header, the candidate is skipped instead of being reported
    as a TRUNCATED file, which would be a false positive.
    """


@dataclass
class CarvedFile:
    """One file recovered from the image."""

    offset: int
    filename: str
    file_type: str
    extension: str
    size: int
    sha256: str
    status: str  # COMPLETE or TRUNCATED
    entropy: float
    entropy_flag: str
    end_reason: str
    data: bytes = field(repr=False, default=b"")

    def to_dict(self) -> dict:
        """Return a JSON-safe dict without the raw bytes."""
        return {
            "offset": self.offset,
            "filename": self.filename,
            "type": self.file_type,
            "extension": self.extension,
            "size_bytes": self.size,
            "sha256": self.sha256,
            "status": self.status,
            "entropy": round(self.entropy, 3),
            "entropy_flag": self.entropy_flag,
            "end_reason": self.end_reason,
        }


class Carver:
    """Carves files out of a raw image using signature scanning."""

    def __init__(self, image_path: str,
                 signatures: list[Signature] | None = None,
                 include_text: bool = True):
        self.image_path = image_path
        self.signatures = signatures if signatures is not None else list_signatures()
        self.include_text = include_text
        self._data: mmap.mmap | None = None
        self._handle = None

    def __enter__(self) -> "Carver":
        self._handle = open(self.image_path, "rb")
        if os.path.getsize(self.image_path) == 0:
            # mmap cannot map an empty file; an empty image has
            # nothing to carve, so use an empty bytes object.
            self._data = b""
        else:
            self._data = mmap.mmap(self._handle.fileno(), 0,
                                   access=mmap.ACCESS_READ)
        return self

    def __exit__(self, *exc) -> None:
        if isinstance(self._data, mmap.mmap):
            self._data.close()
        if self._handle is not None:
            self._handle.close()

    @property
    def image_size(self) -> int:
        """Size of the source image in bytes."""
        assert self._data is not None
        return len(self._data)

    # ------------------------------------------------------------------
    # End-of-file finders, one per end_mode
    # ------------------------------------------------------------------

    def _end_by_footer(self, sig: Signature, start: int) -> tuple[int, str, bool]:
        """Search for the footer. Returns (end, reason, complete)."""
        assert self._data is not None
        assert sig.footer is not None
        window_end = min(start + sig.max_size, len(self._data))
        search_from = start + len(sig.header) - sig.header_offset
        if sig.name == "ZIP":
            # The End Of Central Directory record sits at the end of
            # the archive, so take the LAST valid occurrence.
            pos = self._data.rfind(sig.footer, search_from, window_end)
            while pos >= 0:
                # Validate: comment length field must fit in the window.
                if pos + 22 <= len(self._data):
                    comment_len = struct.unpack_from(
                        "<H", self._data, pos + 20)[0]
                    if pos + 22 + comment_len <= window_end:
                        return pos + 22 + comment_len, \
                            "footer found (End Of Central Directory)", True
                pos = self._data.rfind(sig.footer, search_from, pos)
            return window_end, "footer (End Of Central Directory) not found", False
        pos = self._data.find(sig.footer, search_from, window_end)
        if pos >= 0:
            return pos + len(sig.footer), "footer found", True
        return window_end, "footer not found", False

    def _end_by_size_field(self, sig: Signature, start: int) -> tuple[int, str, bool]:
        """Read the length stored inside the header."""
        assert self._data is not None
        data = self._data
        try:
            if sig.name == "BMP":
                total = struct.unpack_from("<I", data, start + 2)[0]
                if total < 54 or total > sig.max_size:
                    raise NotAFile("bad BMP size field")
            elif sig.name == "WAV":
                if data[start + 8:start + 12] != b"WAVE":
                    raise NotAFile("RIFF chunk is not WAVE")
                total = 8 + struct.unpack_from("<I", data, start + 4)[0]
                if total < 44 or total > sig.max_size:
                    raise NotAFile("bad WAV size field")
            elif sig.name == "SQLite":
                page_size = struct.unpack_from(">H", data, start + 16)[0]
                if page_size == 1:
                    page_size = 65536
                page_count = struct.unpack_from(">I", data, start + 28)[0]
                total = page_size * page_count
                if page_size < 512 or total <= 0 or total > sig.max_size:
                    raise ValueError("bad SQLite size fields")
            elif sig.name == "PE":
                if len(data) < start + 0x40:
                    raise NotAFile("file too short for a PE header")
                e_lfanew = struct.unpack_from("<I", data, start + 0x3C)[0]
                pe_off = start + e_lfanew
                if data[pe_off:pe_off + 4] != b"PE\x00\x00":
                    raise NotAFile("PE signature not found")
                opt_off = pe_off + 24
                size_of_image = struct.unpack_from(
                    "<I", data, opt_off + 56)[0]
                total = size_of_image
                if total <= 0 or total > sig.max_size:
                    raise NotAFile("bad PE SizeOfImage")
            else:
                raise ValueError("no size-field parser for " + sig.name)
        except NotAFile:
            raise
        except (ValueError, struct.error, IndexError) as exc:
            end = min(start + sig.max_size, len(data))
            return end, "size field unreadable (%s)" % exc, False
        end = start + total
        if end > len(data):
            return len(data), "size field runs past end of image", False
        return end, "size field in header", True

    def _end_by_stream(self, sig: Signature, start: int) -> tuple[int, str, bool]:
        """Decode a GZIP stream to find where it ends."""
        assert self._data is not None
        data = self._data
        if sig.name != "GZIP":
            return min(start + sig.max_size, len(data)), \
                "no stream parser for " + sig.name, False
        decompressor = zlib.decompressobj(31)  # 31 = gzip wrapper
        limit = min(start + sig.max_size, len(data))
        pos = start
        produced = 0
        try:
            while pos < limit:
                chunk = data[pos:min(pos + 65536, limit)]
                produced += len(decompressor.decompress(chunk))
                if decompressor.eof:
                    consumed = len(chunk) - len(decompressor.unused_data)
                    return pos + consumed, "gzip stream end reached", True
                pos += len(chunk)
        except zlib.error as exc:
            if produced == 0:
                # The stream was never valid: a chance 1F 8B in
                # random data, not a real GZIP file.
                raise NotAFile("gzip stream invalid from the start")
            return pos, "gzip stream corrupt (%s)" % exc, False
        return limit, "gzip stream runs past size cap or end of image", False

    def _end_by_structure(self, sig: Signature, start: int) -> tuple[int, str, bool]:
        """Type-specific end finders for MP3, TAR and ELF."""
        assert self._data is not None
        if sig.name in ("MP3", "MP3_ID3"):
            return self._end_mp3(start)
        if sig.name == "TAR":
            return self._end_tar(start)
        if sig.name == "ELF":
            return self._end_elf(start)
        return min(start + sig.max_size, len(self._data)), \
            "no structure parser for " + sig.name, False

    # MPEG audio frame tables (MPEG-1, Layer III only, the common case).
    _MP3_BITRATES = [None, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160,
                     192, 224, 256, 320, None]
    _MP3_RATES = [44100, 48000, 32000, None]

    def _end_mp3(self, start: int) -> tuple[int, str, bool]:
        """Walk MPEG audio frames until an invalid frame is found."""
        assert self._data is not None
        data = self._data
        pos = start
        if data[pos:pos + 3] == b"ID3":
            # ID3v2 tag: size is a synchsafe integer at offset 6.
            tag_size = 0
            for byte in data[pos + 6:pos + 10]:
                tag_size = (tag_size << 7) | (byte & 0x7F)
            pos += 10 + tag_size
        frames = 0
        while pos + 4 <= len(data):
            if data[pos] != 0xFF or (data[pos + 1] & 0xE0) != 0xE0:
                break
            byte2 = data[pos + 1]
            byte3 = data[pos + 2]
            version = (byte2 >> 3) & 0x03
            layer = (byte2 >> 1) & 0x03
            bitrate_index = (byte3 >> 4) & 0x0F
            rate_index = (byte3 >> 2) & 0x03
            padding = (byte3 >> 1) & 0x01
            # MPEG-1 (version 3), Layer III (layer 1).
            if version != 3 or layer != 1:
                break
            bitrate = self._MP3_BITRATES[bitrate_index]
            rate = self._MP3_RATES[rate_index]
            if bitrate is None or rate is None:
                break
            frame_len = 144 * bitrate * 1000 // rate + padding
            if frame_len <= 0:
                break
            pos += frame_len
            frames += 1
            if frames > 100000:
                break
        if frames >= 2:
            return pos, "walked %d valid MP3 frames" % frames, True
        # A lone frame sync is weak evidence: it occurs by chance in
        # random data. Skip the candidate instead of reporting a
        # false-positive TRUNCATED file.
        raise NotAFile("fewer than 2 valid MP3 frames found")

    def _end_tar(self, start: int) -> tuple[int, str, bool]:
        """A TAR archive ends with two 512-byte blocks of zeroes."""
        assert self._data is not None
        data = self._data
        pos = start
        limit = min(start + 500 * 1024 * 1024, len(data))
        while pos + 1024 <= limit:
            if data[pos:pos + 1024] == b"\x00" * 1024:
                return pos + 1024, "two zero blocks (TAR end)", True
            pos += 512
        return limit, "TAR end blocks not found", False

    def _end_elf(self, start: int) -> tuple[int, str, bool]:
        """End is the end of the ELF section header table, when present."""
        assert self._data is not None
        data = self._data
        try:
            elf_class = data[start + 4]
            if elf_class == 2:  # 64-bit
                shoff = struct.unpack_from("<Q", data, start + 0x28)[0]
                shentsize = struct.unpack_from("<H", data, start + 0x3A)[0]
                shnum = struct.unpack_from("<H", data, start + 0x3C)[0]
            elif elf_class == 1:  # 32-bit
                shoff = struct.unpack_from("<I", data, start + 0x20)[0]
                shentsize = struct.unpack_from("<H", data, start + 0x2E)[0]
                shnum = struct.unpack_from("<H", data, start + 0x30)[0]
            else:
                raise ValueError("unknown ELF class")
            if shoff == 0 or shnum == 0 or shentsize == 0:
                raise ValueError("no section headers")
            end = start + shoff + shentsize * shnum
            if end > len(data) or end > start + 100 * 1024 * 1024:
                raise ValueError("section table runs past image")
            return end, "end of section header table", True
        except (ValueError, struct.error, IndexError) as exc:
            return min(start + 100 * 1024 * 1024, len(data)), \
                "ELF section table unreadable (%s)" % exc, False

    def _find_end(self, sig: Signature, start: int) -> tuple[int, str, bool]:
        """Dispatch to the right end finder for this signature."""
        if sig.end_mode == "footer":
            return self._end_by_footer(sig, start)
        if sig.end_mode == "size_field":
            return self._end_by_size_field(sig, start)
        if sig.end_mode == "stream":
            return self._end_by_stream(sig, start)
        if sig.end_mode == "structure":
            return self._end_by_structure(sig, start)
        return min(start + sig.max_size, len(self._data or b"")), \
            "no end finder for " + sig.name, False

    # ------------------------------------------------------------------
    # Main carve
    # ------------------------------------------------------------------

    def carve(self) -> list[CarvedFile]:
        """Carve every known signature out of the image.

        Returns the carved files ordered by offset.
        """
        assert self._data is not None
        data = self._data

        # 1. Collect every header occurrence for every signature.
        candidates: list[tuple[int, Signature]] = []
        for sig in self.signatures:
            if sig.end_mode == "text_run":
                continue
            for offset in find_all_headers(data, sig):
                candidates.append((offset, sig))
        candidates.sort(key=lambda item: (item[0], item[1].name))

        carved: list[CarvedFile] = []
        consumed: list[tuple[int, int]] = []  # (start, end) regions

        def is_consumed(offset: int) -> bool:
            for c_start, c_end in consumed:
                if c_start <= offset < c_end:
                    return True
            return False

        # 2. Carve in offset order, skipping headers inside carved files.
        for offset, sig in candidates:
            if is_consumed(offset):
                continue
            if offset < 0 or offset >= len(data):
                continue
            try:
                end, reason, complete = self._find_end(sig, offset)
            except NotAFile:
                # Weak header that failed its structure check: not a
                # real file, skip it instead of reporting a false hit.
                continue
            end = max(offset + 1, min(end, len(data)))
            blob = bytes(data[offset:end])
            entropy = shannon_entropy(blob)
            carved.append(CarvedFile(
                offset=offset,
                filename="",
                file_type=sig.name,
                extension=sig.extension,
                size=len(blob),
                sha256=sha256_bytes(blob),
                status="COMPLETE" if complete else "TRUNCATED",
                entropy=entropy,
                entropy_flag=entropy_flag(entropy),
                end_reason=reason,
                data=blob,
            ))
            consumed.append((offset, end))

        # 3. Plain-text runs in the gaps between carved files.
        if self.include_text:
            text_sig = next(
                (s for s in self.signatures if s.end_mode == "text_run"), None)
            if text_sig is not None:
                for match in _TEXT_RUN_RE.finditer(bytes(data)):
                    run_start, run_end = match.span()
                    if is_consumed(run_start):
                        continue
                    # Stop the run at the next carved region, if any.
                    cut = run_end
                    for c_start, _ in consumed:
                        if run_start < c_start < cut:
                            cut = c_start
                    if cut - run_start < TEXT_MIN_RUN:
                        continue
                    blob = bytes(data[run_start:cut])
                    entropy = shannon_entropy(blob)
                    carved.append(CarvedFile(
                        offset=run_start,
                        filename="",
                        file_type="TXT",
                        extension="txt",
                        size=len(blob),
                        sha256=sha256_bytes(blob),
                        status="COMPLETE",
                        entropy=entropy,
                        entropy_flag=entropy_flag(entropy),
                        end_reason="printable run of %d bytes" % len(blob),
                        data=blob,
                    ))
                    consumed.append((run_start, cut))

        carved.sort(key=lambda item: item.offset)
        for index, item in enumerate(carved, start=1):
            item.filename = "%08d_%03d.%s" % (item.offset, index, item.extension)
        return carved
