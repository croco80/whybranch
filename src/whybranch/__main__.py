"""Allow running WhyBranch via `python -m whybranch`."""

from __future__ import annotations

import sys

from whybranch.cli import main

if __name__ == "__main__":
    sys.exit(main())
