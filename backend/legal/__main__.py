"""Allow `python -m legal` from the backend directory."""

from __future__ import annotations

import sys

from legal.main import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
