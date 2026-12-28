#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""CLI wrapper for the LOG-02 disabled-jobs framework (deployed to /usr/local/libexec)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from disabled_jobs import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
