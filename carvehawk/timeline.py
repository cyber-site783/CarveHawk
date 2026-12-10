"""Timeline output for CarveHawk.

The timeline lists every carved file in offset order (the order the
data sits on the disk) with its type, size, hash and status, so an
investigator can see what was found, where, and in what order.
"""

import csv

from .carver import CarvedFile

TIMELINE_FIELDS = ["offset", "filename", "type", "size_bytes",
                   "sha256", "status", "entropy", "entropy_flag",
                   "end_reason"]


def build_timeline_rows(carved_files: list[CarvedFile]) -> list[dict]:
    """Build timeline rows ordered by offset (disk order)."""
    rows = []
    for item in sorted(carved_files, key=lambda f: f.offset):
        rows.append({
            "offset": item.offset,
            "filename": item.filename,
            "type": item.file_type,
            "size_bytes": item.size,
            "sha256": item.sha256,
            "status": item.status,
            "entropy": round(item.entropy, 3),
            "entropy_flag": item.entropy_flag,
            "end_reason": item.end_reason,
        })
    return rows


def write_timeline_csv(rows: list[dict], path: str) -> None:
    """Write timeline rows to a CSV file."""
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=TIMELINE_FIELDS)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def timeline_as_text(rows: list[dict]) -> str:
    """Render the timeline as plain text lines."""
    lines = ["offset      type      size  status      sha256 (first 16)  file"]
    for row in rows:
        lines.append("%-11d %-9s %-5d %-11s %-18s %s" % (
            row["offset"], row["type"], row["size_bytes"], row["status"],
            row["sha256"][:16], row["filename"]))
    return "\n".join(lines)
