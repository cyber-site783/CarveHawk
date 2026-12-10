"""Command-line interface for CarveHawk.

Usage:
    python3 carvehawk.py carve <image> [-o OUTDIR] [--report all|text|json|html]
                                [--config FILE] [--max-size BYTES] [--no-text]
    python3 carvehawk.py hash <image>
    python3 carvehawk.py --demo
    python3 carvehawk.py --version

CarveHawk reads a LOCAL file supplied by the user (a disk image or
any raw file). It never targets a live machine, a network, or an IP
address. Use it only on images you own or are authorised to examine.
"""

import argparse
import os
import sys

from . import __version__
from .carver import Carver
from .config import load_config, merge_signatures
from .demo import build_demo_image, verify_carve
from .hashing import (
    build_custody_record,
    sha256_file,
    utc_now,
    write_custody_csv,
    write_custody_json,
)
from .reports import (
    build_report_data,
    render_html_report,
    render_json_report,
    render_text_report,
)
from .signatures import list_signatures
from .timeline import build_timeline_rows, write_timeline_csv


def _parse_max_size(value: str) -> int:
    """Parse a size like '10M', '512K' or '1048576' into bytes."""
    text = value.strip().upper()
    multipliers = {"K": 1024, "M": 1024 ** 2, "G": 1024 ** 3}
    if text and text[-1] in multipliers:
        return int(text[:-1]) * multipliers[text[-1]]
    return int(text)


def _run_carve(args: argparse.Namespace) -> int:
    """Run the carve subcommand."""
    if not os.path.isfile(args.image):
        print("Error: image file not found: %s" % args.image, file=sys.stderr)
        return 2

    signatures = list_signatures()
    if args.config:
        try:
            custom = load_config(args.config)
        except (OSError, ValueError) as exc:
            print("Error: could not load config: %s" % exc, file=sys.stderr)
            return 2
        signatures = merge_signatures(signatures, custom)
        print("Loaded %d custom signature(s) from %s"
              % (len(custom), args.config))

    if args.max_size is not None:
        cap = _parse_max_size(args.max_size)
        for sig in signatures:
            sig.max_size = min(sig.max_size, cap)

    started_at = utc_now()
    image_hash, image_size = sha256_file(args.image)
    print("Image SHA-256: %s" % image_hash)
    print("Image size   : %d bytes" % image_size)

    outdir = args.output
    carved_dir = os.path.join(outdir, "carved")
    os.makedirs(carved_dir, exist_ok=True)

    with Carver(args.image, signatures=signatures,
                include_text=not args.no_text) as carver:
        carved_files = carver.carve()
    finished_at = utc_now()

    for item in carved_files:
        path = os.path.join(carved_dir, item.filename)
        with open(path, "wb") as handle:
            handle.write(item.data)

    report = build_report_data(args.image, image_hash, image_size,
                               started_at, finished_at, carved_files)

    text = render_text_report(report)
    print()
    print(text)
    with open(os.path.join(outdir, "report.txt"), "w",
              encoding="utf-8") as handle:
        handle.write(text)
    with open(os.path.join(outdir, "report.json"), "w",
              encoding="utf-8") as handle:
        handle.write(render_json_report(report))

    want = args.report
    if want in ("html", "all"):
        with open(os.path.join(outdir, "report.html"), "w",
                  encoding="utf-8") as handle:
            handle.write(render_html_report(report))

    rows = build_timeline_rows(carved_files)
    write_timeline_csv(rows, os.path.join(outdir, "timeline.csv"))

    custody = build_custody_record(args.image, image_hash, image_size,
                                   started_at, finished_at,
                                   [item.to_dict() for item in carved_files])
    write_custody_json(custody, os.path.join(outdir, "custody.json"))
    write_custody_csv(custody, os.path.join(outdir, "custody.csv"))

    print("Output written to: %s" % os.path.abspath(outdir))
    print("  carved/      - recovered files")
    print("  report.txt   - human-readable report")
    print("  report.json  - machine-readable report")
    if want in ("html", "all"):
        print("  report.html  - HTML report")
    print("  timeline.csv - carved files in disk (offset) order")
    print("  custody.json - chain-of-custody log (JSON)")
    print("  custody.csv  - chain-of-custody log (CSV)")
    return 0


def _run_hash(args: argparse.Namespace) -> int:
    """Run the hash subcommand."""
    if not os.path.isfile(args.image):
        print("Error: file not found: %s" % args.image, file=sys.stderr)
        return 2
    digest, size = sha256_file(args.image)
    print("%s  %s (%d bytes)" % (digest, args.image, size))
    return 0


def _run_demo() -> int:
    """Run the one-command demo: build, carve, verify."""
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    demo_dir = os.path.join(base, "demo")
    image_path = os.path.join(demo_dir, "mehfil_demo.img")
    expected = build_demo_image(image_path)
    print("Demo image built: %s (%d bytes, %d embedded files)"
          % (image_path, expected["image_size_bytes"],
             len(expected["files"])))
    outdir = os.path.join(demo_dir, "output")
    args = argparse.Namespace(
        image=image_path, output=outdir, report="all", config=None,
        max_size=None, no_text=False)
    code = _run_carve(args)
    if code != 0:
        return code
    return verify_carve(outdir,
                        os.path.join(demo_dir, "expected.json"))


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(
        prog="carvehawk",
        description="CarveHawk v%s - carve files out of a local disk "
                    "image and build an evidence report. Local files "
                    "only; never targets a live machine or network."
                    % __version__)
    parser.add_argument("--version", action="version",
                        version="CarveHawk v%s" % __version__)
    parser.add_argument("--demo", action="store_true",
                        help="run the one-command demo (builds its own "
                             "test image, carves it, verifies the result)")
    sub = parser.add_subparsers(dest="command")

    carve = sub.add_parser("carve", help="carve files out of a disk image")
    carve.add_argument("image", help="path to the local disk image file")
    carve.add_argument("-o", "--output", default="carvehawk_output",
                       help="output folder (default: carvehawk_output)")
    carve.add_argument("--report", choices=["text", "json", "html", "all"],
                       default="all",
                       help="which report formats to write (default: all)")
    carve.add_argument("--config", default=None,
                       help="optional JSON config with custom signatures")
    carve.add_argument("--max-size", default=None,
                       help="cap every carve at this size, e.g. 10M, 512K")
    carve.add_argument("--no-text", action="store_true",
                       help="do not carve plain-text runs")
    carve.set_defaults(func=_run_carve)

    hash_cmd = sub.add_parser("hash", help="print the SHA-256 of a file")
    hash_cmd.add_argument("image", help="path to the local file")
    hash_cmd.set_defaults(func=_run_hash)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.demo:
        return _run_demo()
    if hasattr(args, "func"):
        return args.func(args)
    parser.print_help()
    return 0
