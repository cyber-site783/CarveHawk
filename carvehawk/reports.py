"""Reports for CarveHawk: plain text, JSON and HTML.

Every carve run produces a text report and a JSON report. The HTML
report is produced when the user asks for it (or with --report all).
All three reports describe the same run: the source image and its
hash, the carved files with offset, type, size, SHA-256, status and
entropy, and the chain-of-custody summary.
"""

import html as html_lib
import json

from . import __version__
from .carver import CarvedFile


def build_report_data(image_path: str, image_hash: str, image_size: int,
                      started_at: str, finished_at: str,
                      carved_files: list[CarvedFile]) -> dict:
    """Build the shared report data structure used by all formats."""
    files = [item.to_dict() for item in carved_files]
    return {
        "tool": "CarveHawk",
        "version": __version__,
        "image": {
            "path": image_path,
            "size_bytes": image_size,
            "sha256": image_hash,
        },
        "carve": {
            "started_at_utc": started_at,
            "finished_at_utc": finished_at,
            "files_carved": len(files),
            "files_complete": sum(
                1 for f in files if f["status"] == "COMPLETE"),
            "files_truncated": sum(
                1 for f in files if f["status"] == "TRUNCATED"),
            "files_high_entropy": sum(
                1 for f in files if f["entropy_flag"] == "HIGH"),
        },
        "files": files,
        "note": (
            "COMPLETE means the real end of the file was found "
            "(footer, size field, stream end or structure). TRUNCATED "
            "means the end could not be found before the size cap or "
            "the end of the image, so the recovered file may be "
            "incomplete. Verify every carved file against its "
            "SHA-256 before using it as evidence."
        ),
    }


def render_text_report(report: dict) -> str:
    """Render the report as human-readable plain text."""
    lines = []
    lines.append("=" * 70)
    lines.append("CarveHawk v%s - Disk Evidence Carving Report" % report["version"])
    lines.append("=" * 70)
    lines.append("")
    lines.append("Source image : %s" % report["image"]["path"])
    lines.append("Image size   : %d bytes" % report["image"]["size_bytes"])
    lines.append("Image SHA-256: %s" % report["image"]["sha256"])
    lines.append("Carved at    : %s UTC" % report["carve"]["started_at_utc"])
    lines.append("")
    summary = report["carve"]
    lines.append("Files carved : %d  (COMPLETE: %d, TRUNCATED: %d, "
                 "HIGH entropy: %d)" % (
                     summary["files_carved"], summary["files_complete"],
                     summary["files_truncated"],
                     summary["files_high_entropy"]))
    lines.append("")
    lines.append("-" * 70)
    lines.append("%-11s %-9s %-8s %-11s %-7s  %s" % (
        "OFFSET", "TYPE", "SIZE", "STATUS", "ENTROPY", "SHA-256"))
    lines.append("-" * 70)
    for item in report["files"]:
        lines.append("%-11d %-9s %-8d %-11s %-7.2f  %s  %s" % (
            item["offset"], item["type"], item["size_bytes"],
            item["status"], item["entropy"], item["sha256"][:16],
            item["filename"]))
    lines.append("-" * 70)
    lines.append("")
    lines.append(report["note"])
    lines.append("")
    lines.append("Carved files are saved in the output folder under "
                 "'carved/'.")
    return "\n".join(lines) + "\n"


def render_json_report(report: dict) -> str:
    """Render the report as JSON text."""
    return json.dumps(report, indent=2) + "\n"


def render_html_report(report: dict) -> str:
    """Render the report as a small self-contained HTML page."""
    esc = html_lib.escape
    rows = []
    for item in report["files"]:
        status_class = ("ok" if item["status"] == "COMPLETE" else "bad")
        rows.append(
            "<tr><td>%d</td><td>%s</td><td>%s</td><td>%d</td>"
            "<td class=\"%s\">%s</td><td>%.2f (%s)</td>"
            "<td><code>%s</code></td><td>%s</td></tr>" % (
                item["offset"], esc(item["type"]), esc(item["filename"]),
                item["size_bytes"], status_class, esc(item["status"]),
                item["entropy"], esc(item["entropy_flag"]),
                esc(item["sha256"]), esc(item["end_reason"])))
    summary = report["carve"]
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CarveHawk Report - %(image_name)s</title>
<style>
body { font-family: sans-serif; margin: 2em; color: #222; }
h1 { font-size: 1.4em; }
table { border-collapse: collapse; width: 100%%; }
th, td { border: 1px solid #bbb; padding: 6px 8px; text-align: left;
  font-size: 0.9em; }
th { background: #17365D; color: #fff; }
tr:nth-child(even) { background: #eef4fb; }
.ok { color: #0a7a1f; font-weight: bold; }
.bad { color: #b00020; font-weight: bold; }
code { font-size: 0.85em; word-break: break-all; }
.note { background: #fff8e1; border: 1px solid #e6c200; padding: 10px; }
</style>
</head>
<body>
<h1>CarveHawk v%(version)s &mdash; Disk Evidence Carving Report</h1>
<p><strong>Source image:</strong> %(image_path)s<br>
<strong>Image size:</strong> %(image_size)d bytes<br>
<strong>Image SHA-256:</strong> <code>%(image_sha)s</code><br>
<strong>Carved at (UTC):</strong> %(started)s</p>
<p><strong>Files carved:</strong> %(total)d &nbsp;|&nbsp;
<strong>COMPLETE:</strong> %(complete)d &nbsp;|&nbsp;
<strong>TRUNCATED:</strong> %(truncated)d &nbsp;|&nbsp;
<strong>HIGH entropy:</strong> %(high)d</p>
<table>
<tr><th>Offset</th><th>Type</th><th>File</th><th>Size</th>
<th>Status</th><th>Entropy</th><th>SHA-256</th><th>End found by</th></tr>
%(rows)s
</table>
<p class="note">%(note)s</p>
</body>
</html>
""" % {
        "image_name": esc(report["image"]["path"].split("/")[-1]),
        "version": esc(report["version"]),
        "image_path": esc(report["image"]["path"]),
        "image_size": report["image"]["size_bytes"],
        "image_sha": esc(report["image"]["sha256"]),
        "started": esc(report["carve"]["started_at_utc"]),
        "total": summary["files_carved"],
        "complete": summary["files_complete"],
        "truncated": summary["files_truncated"],
        "high": summary["files_high_entropy"],
        "rows": "\n".join(rows),
        "note": esc(report["note"]),
    }
