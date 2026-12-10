"""Package entry point so ``python3 -m carvehawk`` works."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
