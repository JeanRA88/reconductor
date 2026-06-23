"""Allow ``python -m reconductor`` to behave like the installed CLI."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
