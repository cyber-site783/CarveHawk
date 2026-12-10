# CarveHawk v1.0.0 — Advanced File Carver and Disk Evidence Analyzer

> **Scope — read this first:** CarveHawk reads a **local file you supply**
> (a disk image or any raw file) and carves deleted or embedded files out
> of it. It **never** targets a live machine, a network, or an IP address.
> Use it only on disk images you own or are authorised to examine, such
> as images you built yourself in your own lab.

CarveHawk is a Python command-line tool (standard library only, zero
setup) that scans a raw disk image for known file signatures, recovers
the files it finds, hashes everything for evidence integrity, and
produces a text, JSON and HTML report plus a timeline and a
chain-of-custody log.

## Name check

The name **CarveHawk** was checked before release and is unique:

- GitHub API repository search for `CarveHawk`: **0 repositories**
- Google exact-phrase search for `"CarveHawk"`: **no such tool or project**

## Features

- **Signature-based carving** — 16 built-in signatures: JPEG, PNG, GIF
  (87a/89a), BMP, PDF, ZIP, TAR, GZIP, MP3 (frame sync and ID3), WAV,
  SQLite, ELF, PE (MZ), and plain-text runs. DOCX, XLSX and PPTX files
  are ZIP archives, so they are carved as ZIP and open after renaming.
- **Honest status** — every carved file is `COMPLETE` (its real end was
  found: footer, size field, stream end, or structure) or `TRUNCATED`
  (the end could not be found before the size cap or the end of the
  image, so the file may be incomplete).
- **Evidence integrity** — the whole source image is SHA-256 hashed
  before carving; every carved file is SHA-256 hashed after carving.
- **Chain of custody** — a custody log (JSON + CSV) records the image
  hash, the carve time, and every file found.
- **Timeline** — `timeline.csv` lists carved files in disk (offset)
  order with type, size, hash and status.
- **Entropy** — Shannon entropy per carved file; files at 7.5 or above
  are flagged HIGH (likely compressed or encrypted).
- **Reports** — human-readable text, machine-readable JSON, and a
  self-contained HTML report.
- **Custom signatures** — an optional JSON config file adds your own
  footer-based signatures; the tool works fully without it.
- **One-command demo** — `demo.sh` builds its own test image, carves
  it, and verifies the result, including one passing case and one
  failing case.

## Requirements

- Python 3.8 or newer. **No extra packages** — standard library only.
- A local disk image file to examine.

## Quick start

```sh
git clone https://github.com/cyber-site783/CarveHawk-.git
cd CarveHawk-
./demo.sh
```

That is the whole demo: clone, one command, verdict table. Nothing
else to install.

## Usage

```sh
# Carve files out of a disk image (writes reports + timeline + custody log)
python3 carvehawk.py carve <image> [-o OUTDIR] [--report all|text|json|html]
                          [--config FILE] [--max-size BYTES] [--no-text]

# Hash a file (SHA-256)
python3 carvehawk.py hash <image>

# Run the one-command demo
python3 carvehawk.py --demo

# Print the version
python3 carvehawk.py --version
```

### Example input you already have

If you did the Ezitech "Wedding Planner Data Breach" lab, you already
own a disk image. Carve it with:

```sh
python3 carvehawk.py carve ~/Mehfil_Evidence/mehfil_disk.img -o mehfil_carve
```

The five booking files (`booking_001.txt` … `booking_005.txt`) sit
inside that image, and CarveHawk will recover them as plain-text runs
and list them in `timeline.csv` with their offsets and SHA-256 hashes.

### Output

```
carvehawk_output/
  carved/        recovered files, named <offset>_<number>.<ext>
  report.txt     human-readable report
  report.json    machine-readable report
  report.html    HTML report (with --report html or all)
  timeline.csv   carved files in disk (offset) order
  custody.json   chain-of-custody log (JSON)
  custody.csv    chain-of-custody log (CSV)
```

## How carving works

1. The image is hashed (SHA-256) and memory-mapped — the source file
   is never modified.
2. Every known header is located. Headers are processed in offset
   order; a header inside a file already carved is skipped, so a file
   stored inside an archive is not carved twice.
3. The end of each file is found by its type:
   - **Footer** (JPEG, PNG, GIF, PDF, ZIP): the footer bytes are
     searched for, up to the per-type size cap.
   - **Size field** (BMP, WAV, SQLite, PE): the length stored in the
     header is read (for example the BMP file size, the RIFF size, the
     SQLite page size × page count, or the PE SizeOfImage).
   - **Stream** (GZIP): the stream is decoded with zlib until it ends.
   - **Structure** (MP3, TAR, ELF): MP3 frames are walked, TAR is cut
     at its two zero end-blocks, ELF ends at its section header table.
   - **Text run**: a run of at least 256 printable ASCII bytes.
4. Each carved file is hashed, its entropy is measured, and it is
   saved under `carved/` with its offset in the filename.
5. Reports, timeline and custody log are written.

## Custom signatures (optional)

```sh
python3 carvehawk.py carve disk.img --config examples/carvehawk.conf
```

Config format (`examples/carvehawk.conf` is a working example):

```json
{
  "signatures": [
    {
      "name": "MYFORMAT",
      "extension": "myf",
      "header_hex": "4D 59 46 00",
      "footer_hex": "45 4E 44 00",
      "max_size": 10485760,
      "description": "My custom format"
    }
  ]
}
```

Only footer-based signatures can be added through config. A custom
signature with the same name as a built-in one replaces it.

## Demo

`./demo.sh` (or `python3 carvehawk.py --demo`) builds a test disk
image with 14 known embedded files (JPEG, PNG, PDF, ZIP, text, GZIP,
TAR, WAV, SQLite, ELF, PE, BMP, MP3, GIF), carves it, and prints a
verdict table. It shows two cases in one run:

- **Passing case** — all 14 known files recovered `COMPLETE` with
  SHA-256 hashes matching the originals.
- **Failing case** — a JPEG whose footer was cut off at the end of the
  image is reported as `TRUNCATED`, not silently passed off as whole.

## Tests

```sh
./tests/run_tests.sh
# or
python3 -m unittest discover -s tests -v
```

## Project layout

```
CarveHawk/
  carvehawk.py            CLI entry point
  carvehawk/
    __init__.py           version
    __main__.py           python3 -m carvehawk
    cli.py                argument parsing and subcommands
    signatures.py         built-in signature database
    carver.py             carving engine
    hashing.py            SHA-256 + chain-of-custody log
    entropy.py            Shannon entropy
    timeline.py           timeline CSV output
    reports.py            text / JSON / HTML reports
    config.py             optional custom-signature config
    demo.py               demo image builder + verifier
  tests/                  unit tests (stdlib unittest only)
  examples/
    carvehawk.conf        example custom-signature config
  demo.sh                 one-command demo
```

## Limits (read before trusting a result)

- Carving is signature-based: a file whose header was overwritten
  cannot be found, and a file with no known signature is invisible
  except as a plain-text run.
- A `COMPLETE` file has a found end, but its middle bytes are not
  verified — always check the SHA-256 against a known-good copy when
  one exists.
- A `TRUNCATED` file may be partial; do not present it as a whole
  file in evidence.
- Very large images are memory-mapped, not loaded fully, but carving
  still takes time proportional to image size.

## License

MIT — see `LICENSE`.
