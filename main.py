#!/usr/bin/env python3
"""
Agent389 — main.py
=====================
Top-level entry point: `python3 main.py --target <url>`.

All CLI logic (argument parsing, ScanConfig construction, orchestrator
invocation) lives in core/__main__.py, which is also runnable directly as
`python3 -m core --target <url>`. This file is a thin alias so the project
has a conventional root-level entry point and so setup.py's installed
`agent389` console script has one obvious place to point to — it does not
duplicate any logic, to avoid the two ever drifting apart.
"""

import sys

from core.__main__ import main

if __name__ == "__main__":
    sys.exit(main())
