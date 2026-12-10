# Changelog

## v1.0.0 — 2026-12-10

- First release.
- Signature-based carving for 16 file types: JPEG, PNG, GIF (87a/89a),
  BMP, PDF, ZIP, TAR, GZIP, MP3 (frame sync and ID3), WAV, SQLite,
  ELF, PE (MZ), plain-text runs.
- Whole-image SHA-256 before carving, per-file SHA-256 after carving.
- Chain-of-custody log (JSON + CSV) and timeline CSV in disk order.
- Shannon entropy per carved file with HIGH flag at 7.5.
- Text, JSON and HTML reports.
- Optional JSON config for custom footer-based signatures.
- One-command demo (`demo.sh`) with a passing case (14 files recovered,
  hashes match) and a failing case (cut-off JPEG flagged TRUNCATED).
- Unit tests (stdlib unittest only).
