#!/bin/sh
# CarveHawk demo - one command, no setup, no downloads.
# Builds a test disk image, carves it, and verifies the result:
#   PASSING case - 14 known files recovered COMPLETE, hashes match.
#   FAILING case - a JPEG cut off at the end of the image is flagged TRUNCATED.
set -e
cd "$(dirname "$0")"
python3 carvehawk.py --demo
