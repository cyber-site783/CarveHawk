#!/usr/bin/env python3
"""CarveHawk v1.0.0 - Advanced File Carver and Disk Evidence Analyzer.

CarveHawk reads a LOCAL file supplied by the user (a disk image or
any raw file) and carves deleted or embedded files out of it.
It never targets a live machine, a network, or an IP address.

Usage:
    python3 carvehawk.py carve <image> [-o OUTDIR] [--report all|text|json|html]
    python3 carvehawk.py hash <image>
    python3 carvehawk.py --demo
    python3 carvehawk.py --version

Example (your own lab image from the Ezitech trial):
    python3 carvehawk.py carve ~/Mehfil_Evidence/mehfil_disk.img -o mehfil_carve
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from carvehawk.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
