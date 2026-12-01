#!/usr/bin/env python3
"""SentryMesh CLI entry point: ``python3 scripts/sentrymesh.py <target>``.

Thin wrapper over ``sentrymesh.cli:main`` — see that module for the
full command contract (arguments, artifact layout, exit codes).
"""
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentrymesh.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
