#!/usr/bin/env python3
"""Generate the reproducible Phase 4 analysis package."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from analysis.phase4 import main  # noqa: E402


if __name__ == "__main__":
    main()

