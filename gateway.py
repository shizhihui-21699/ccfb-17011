#!/usr/bin/env python3
"""Convenience entry point: python gateway.py <print-job.prn>

The implementation lives in the stdlib-only ``printgateway`` package.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Keep the launcher working under ``python -I gateway.py``.
_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from printgateway import (  # noqa: E402
    Options,
    Finding,
    Report,
    preflight,
    preflight_bytes,
    preflight_path,
    scan_buffer,
)
from printgateway.cli import main

__all__ = [
    "Options",
    "Finding",
    "Report",
    "preflight",
    "preflight_bytes",
    "preflight_path",
    "scan_buffer",
    "main",
    "scan_job",
]


def scan_job(source, *, options=None) -> Report:
    """Backward-friendly alias for callers expecting ``scan_job``."""
    return preflight(source, options=options)


if __name__ == "__main__":
    raise SystemExit(main())
