"""Allow `python -m lockfile_guard` to run the CLI."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    main()
