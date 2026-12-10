"""Evidence hashing and chain-of-custody logging for CarveHawk.

Every carve starts by hashing the whole source image, so the evidence
can be proven unchanged. Every carved file is hashed too, and the whole
run is written to a chain-of-custody log (JSON and CSV) that records
what was examined, when, and what was found.
"""

import csv
import hashlib
import json
import os
from datetime import datetime, timezone

from . import __version__

CHUNK_SIZE = 1024 * 1024


def sha256_bytes(data: bytes) -> str:
    """Return the hex SHA-256 of a bytes object."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> tuple[str, int]:
    """Return (hex SHA-256, size in bytes) of a file, streamed in chunks."""
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def utc_now() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def build_custody_record(image_path: str, image_hash: str, image_size: int,
                        started_at: str, finished_at: str,
                        carved_files: list[dict]) -> dict:
    """Build the chain-of-custody record for one carve run."""
    return {
        "tool": "CarveHawk",
        "version": __version__,
        "image": {
            "path": os.path.abspath(image_path),
            "name": os.path.basename(image_path),
            "size_bytes": image_size,
            "sha256": image_hash,
        },
        "carve": {
            "started_at_utc": started_at,
            "finished_at_utc": finished_at,
            "files_carved": len(carved_files),
            "files_complete": sum(
                1 for f in carved_files if f["status"] == "COMPLETE"),
            "files_truncated": sum(
                1 for f in carved_files if f["status"] == "TRUNCATED"),
        },
        "files": carved_files,
        "notes": (
            "The source image was hashed before carving and was not "
            "modified. Each carved file was hashed after carving so "
            "its integrity can be checked again later."
        ),
    }


def write_custody_json(record: dict, path: str) -> None:
    """Write the custody record as JSON."""
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2)
        handle.write("\n")


def write_custody_csv(record: dict, path: str) -> None:
    """Write the carved-file list of the custody record as CSV."""
    fieldnames = ["offset", "filename", "type", "size_bytes",
                  "sha256", "status", "entropy"]
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for item in record["files"]:
            writer.writerow({key: item.get(key, "") for key in fieldnames})
