"""Lightweight PostScript/PJL print-job preflight gateway."""

from .analyzer import Options, PsAnalyzer
from .gateway import preflight, preflight_bytes, preflight_path, scan_buffer

# Common semantic alias for gateway integrations.
scan_job = preflight
from .model import Finding, Report

__all__ = [
    "Options",
    "PsAnalyzer",
    "Finding",
    "Report",
    "preflight",
    "preflight_bytes",
    "preflight_path",
    "scan_buffer",
    "scan_job",
]

__version__ = "0.1.0"
