#!/bin/sh
# Run the CarveHawk unit tests (stdlib unittest only, no dependencies).
set -e
cd "$(dirname "$0")/.."
python3 -m unittest discover -s tests -v
