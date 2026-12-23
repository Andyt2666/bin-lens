"""Module execution entry point for python -m bin_lens."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
