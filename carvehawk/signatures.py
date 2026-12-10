"""Signature database for CarveHawk.

Each signature describes one file type: a header (magic bytes), an
optional footer, a maximum carve size, and how the end of the file is
found. Footer-based types are carved until their footer is found.
Size-field types (BMP, WAV, SQLite, PE) carry their own length inside
the header. Stream types (GZIP) are carved by decoding the stream.
Footerless types (MP3, TAR, ELF, plain text) use their own structure
(frame walk, zero blocks, section headers, printable runs).
"""

from dataclasses import dataclass, field


@dataclass
class Signature:
    """One carvable file type."""

    name: str
    extension: str
    header: bytes
    footer: bytes | None = None
    max_size: int = 50 * 1024 * 1024
    description: str = ""
    header_offset: int = 0
    # How the end of the file is determined:
    #   "footer"    -> search for the footer bytes
    #   "size_field"-> length is stored inside the header
    #   "stream"    -> decode the stream to find its end (GZIP)
    #   "structure" -> type-specific parser (MP3 frames, TAR blocks, ELF)
    #   "text_run"  -> run of printable bytes
    end_mode: str = "footer"
    notes: str = ""


# Maximum carve sizes (bytes). A file is never carved past its cap;
# hitting the cap means the file is reported as TRUNCATED.
MB = 1024 * 1024

BUILTIN_SIGNATURES: list[Signature] = [
    Signature(
        name="JPEG",
        extension="jpg",
        header=b"\xff\xd8\xff",
        footer=b"\xff\xd9",
        max_size=50 * MB,
        description="JPEG image",
        notes="Header FF D8 FF, footer FF D9.",
    ),
    Signature(
        name="PNG",
        extension="png",
        header=b"\x89PNG\r\n\x1a\n",
        footer=b"IEND\xaeB`\x82",
        max_size=50 * MB,
        description="PNG image",
        notes="Header 89 50 4E 47 0D 0A 1A 0A, footer is the IEND chunk.",
    ),
    Signature(
        name="GIF",
        extension="gif",
        header=b"GIF89a",
        footer=b"\x00;",
        max_size=20 * MB,
        description="GIF image (GIF89a)",
        notes="Trailer byte 3B, normally preceded by a 00 block terminator.",
    ),
    Signature(
        name="GIF87",
        extension="gif",
        header=b"GIF87a",
        footer=b"\x00;",
        max_size=20 * MB,
        description="GIF image (GIF87a)",
        notes="Older GIF variant, same trailer as GIF89a.",
    ),
    Signature(
        name="BMP",
        extension="bmp",
        header=b"BM",
        footer=None,
        max_size=50 * MB,
        description="Windows bitmap image",
        end_mode="size_field",
        notes="Total file size is a little-endian uint32 at offset 2.",
    ),
    Signature(
        name="PDF",
        extension="pdf",
        header=b"%PDF-",
        footer=b"%%EOF",
        max_size=100 * MB,
        description="PDF document",
        notes="Header %PDF-, footer %%EOF (last line of a well-formed PDF).",
    ),
    Signature(
        name="ZIP",
        extension="zip",
        header=b"PK\x03\x04",
        footer=b"PK\x05\x06",
        max_size=500 * MB,
        description="ZIP archive",
        notes=(
            "Footer is the End Of Central Directory record (PK 05 06). "
            "DOCX, XLSX and PPTX files are ZIP archives, so they are "
            "carved as ZIP and can be opened after renaming."
        ),
    ),
    Signature(
        name="TAR",
        extension="tar",
        header=b"ustar",
        footer=None,
        max_size=500 * MB,
        description="TAR archive",
        header_offset=257,
        end_mode="structure",
        notes=(
            "The 'ustar' magic sits at offset 257 inside the 512-byte "
            "header block. A TAR archive ends with two 512-byte blocks "
            "of zeroes."
        ),
    ),
    Signature(
        name="GZIP",
        extension="gz",
        header=b"\x1f\x8b",
        footer=None,
        max_size=200 * MB,
        description="GZIP compressed file",
        end_mode="stream",
        notes="The end of the stream is found by decoding it with zlib.",
    ),
    Signature(
        name="MP3",
        extension="mp3",
        header=b"\xff\xfb",
        footer=None,
        max_size=50 * MB,
        description="MP3 audio (frame sync FF FB)",
        end_mode="structure",
        notes="Carved by walking valid MPEG audio frames.",
    ),
    Signature(
        name="MP3_ID3",
        extension="mp3",
        header=b"ID3",
        footer=None,
        max_size=50 * MB,
        description="MP3 audio with ID3 tag",
        end_mode="structure",
        notes="ID3v2 tag followed by MPEG audio frames.",
    ),
    Signature(
        name="WAV",
        extension="wav",
        header=b"RIFF",
        footer=None,
        max_size=200 * MB,
        description="WAV audio",
        end_mode="size_field",
        notes=(
            "Total size is 8 plus the little-endian RIFF size at "
            "offset 4. The bytes at offset 8 must read 'WAVE'."
        ),
    ),
    Signature(
        name="SQLite",
        extension="db",
        header=b"SQLite format 3\x00",
        footer=None,
        max_size=500 * MB,
        description="SQLite database",
        end_mode="size_field",
        notes=(
            "Page size is a big-endian uint16 at offset 16 (1 means "
            "65536) and page count is a big-endian uint32 at offset 28."
        ),
    ),
    Signature(
        name="ELF",
        extension="elf",
        header=b"\x7fELF",
        footer=None,
        max_size=100 * MB,
        description="ELF executable (Linux binary)",
        end_mode="structure",
        notes=(
            "End is the end of the section header table when section "
            "headers are present, otherwise the carve is bounded by "
            "the next signature or the size cap."
        ),
    ),
    Signature(
        name="PE",
        extension="exe",
        header=b"MZ",
        footer=None,
        max_size=200 * MB,
        description="PE executable (Windows EXE/DLL)",
        end_mode="size_field",
        notes=(
            "SizeOfImage is read from the PE optional header "
            "(e_lfanew at offset 0x3C points at the PE signature)."
        ),
    ),
    Signature(
        name="TXT",
        extension="txt",
        header=b"",
        footer=None,
        max_size=10 * MB,
        description="Plain text run",
        end_mode="text_run",
        notes=(
            "A run of at least 256 printable ASCII bytes (letters, "
            "digits, punctuation, space, tab, newline). No magic "
            "header; found by scanning for printable runs."
        ),
    ),
]

# Minimum length of a printable run that counts as a text file.
TEXT_MIN_RUN = 256

# Bytes that count as printable text.
PRINTABLE = set(b"0123456789abcdefghijklmnopqrstuvwxyz"
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                b" !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~\t\n\r")


def get_signature(name: str) -> Signature | None:
    """Return the built-in signature with this name, or None."""
    for sig in BUILTIN_SIGNATURES:
        if sig.name.upper() == name.upper():
            return sig
    return None


def list_signatures() -> list[Signature]:
    """Return a copy of the built-in signature list."""
    return list(BUILTIN_SIGNATURES)


def find_all_headers(data: bytes, signature: Signature) -> list[int]:
    """Return every offset where this signature header occurs in data.

    For TAR the header magic sits 257 bytes into the block, so the
    reported offset is the start of the 512-byte header block.
    """
    if not signature.header:
        return []
    offsets: list[int] = []
    start = 0
    while True:
        pos = data.find(signature.header, start)
        if pos < 0:
            break
        offsets.append(pos - signature.header_offset)
        start = pos + 1
    return offsets
