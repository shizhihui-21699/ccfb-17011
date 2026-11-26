"""Command line interface: python -m printgateway job.prn"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional, Sequence

from .analyzer import Options
from .gateway import preflight_path


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="printgateway",
        description="Preflight PostScript/PJL print jobs for printer-storage access and obfuscation.",
    )
    p.add_argument("path", help="Print job file to inspect (binary-safe)")
    p.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p.add_argument(
        "--max-nested-mb",
        type=int,
        default=32,
        help="Maximum decoded executable payload size in MiB (default: 32)",
    )
    p.add_argument(
        "--max-depth",
        type=int,
        default=6,
        help="Maximum recursive encoded-payload depth (default: 6)",
    )
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    options = Options(
        max_nested_bytes=max(1, args.max_nested_mb) * 1024 * 1024,
        max_depth=args.max_depth,
    )
    try:
        report = preflight_path(args.path, options=options)
    except OSError as exc:
        print(f"printgateway: cannot inspect {args.path!r}: {exc}", file=sys.stderr)
        return 2

    if args.json:
        json.dump(report.to_dict(), sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        print(report.human())

    return 1 if report.blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
