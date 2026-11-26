"""Job-level orchestration: split UEL/PJL/PostScript and run the analyzers."""

from __future__ import annotations

import mmap
import os
import re
from pathlib import Path
from typing import Any, Optional, Union

from .analyzer import Context, Options, PsAnalyzer
from .model import Finding, Report
from .pjl import scan_pjl_segment
from .symbols import Env

UEL = b"\x1b%-12345X"
PathLike = Union[str, os.PathLike]

# Cheap C-level prefilter.  It skips markers that occur only inside comments,
# literal strings, or complete Hex/ASCII85 literals; outside those regions a
# tracked primitive/storage name selects the symbolic scanner.  The prefilter
# never blocks by itself.
_HINT_RE = re.compile(
    rb"""
    (?P<cap>\b(?:
        file|deletefile|renamefile|filenameforall|status|run
        |cvn|cvx|exec|concatstrings|token|forceput|\.forceput|put
      )\b)
  | (?P<ascii85><~.*?~>)
  | (?P<hex><[0-9A-Fa-f\s]*>)
  | (?P<string>\((?:\\.|[^\\()])*\))
  | (?P<comment>%[^\r\n]*)
    """,
    re.VERBOSE | re.DOTALL,
)


def needs_symbolic_scan(data: Any, start: int, end: int) -> bool:
    pos = start
    while pos < end:
        m = _HINT_RE.search(data, pos, end)
        if m is None:
            return False
        if m.group("cap") is not None:
            return True
        # The match is a complete data/comment region; continue after it.
        pos = m.end()
    return False


def _starts_pjl(buf: Any, start: int, end: int) -> bool:
    p = start
    while p < end and buf[p] in (32, 9, 10, 13):
        p += 1
    return bytes(buf[p : min(end, p + 4)]).upper() == b"@PJL"


def scan_buffer(
    data: Any,
    *,
    source_name: str = "<job>",
    options: Optional[Options] = None,
) -> Report:
    if options is None:
        options = Options()

    try:
        size = len(data)
    except TypeError:
        data = bytes(data)
        size = len(data)

    report = Report(source_name=source_name, byte_count=size)
    ctx = Context.new(report, options)

    pos = 0
    while pos <= size:
        uel = data.find(UEL, pos, size)
        if uel < 0:
            if pos < size:
                _scan_segment(data, pos, size, report, ctx)
            break

        if uel > pos:
            _scan_segment(data, pos, uel, report, ctx)

        pos = uel + len(UEL)
        if pos >= size:
            break

    return report


def _analysis_failed(report: Report, exc: BaseException, source: str) -> None:
    # Fail closed.  A malformed/resource-exhausting job that crashes the
    # static analyzer must not be silently released to the printer.
    report.findings.append(
        Finding(
            rule_id="GATEWAY_ANALYSIS_ERROR",
            title="静态分析未能完成",
            reason=(
                "作业因分析器无法安全解析而被拦截: "
                f"{type(exc).__name__}: {exc}"
            ),
            severity="high",
            category="analysis_limit",
            action="block",
            source=source,
        )
    )


def _scan_segment(
    data: Any,
    start: int,
    end: int,
    report: Report,
    ctx: Context,
) -> None:
    if start >= end:
        return

    if _starts_pjl(data, start, end):
        try:
            ps_ranges = scan_pjl_segment(data, start, end, report, ctx)
        except Exception as exc:  # defensive parser boundary
            _analysis_failed(report, exc, "pjl")
            return

        for ps_start, ps_end in ps_ranges:
            if ps_start < ps_end:
                report.scanned_postscript_segments += 1
                if needs_symbolic_scan(data, ps_start, ps_end):
                    try:
                        PsAnalyzer(data, ctx, env=Env()).analyze(ps_start, ps_end)
                    except Exception as exc:  # fail closed on malformed input
                        _analysis_failed(report, exc, "postscript")
        return

    report.scanned_postscript_segments += 1
    if needs_symbolic_scan(data, start, end):
        try:
            PsAnalyzer(data, ctx, env=Env()).analyze(start, end)
        except Exception as exc:  # fail closed on malformed input
            _analysis_failed(report, exc, "postscript")


def preflight_bytes(
    data: Union[bytes, bytearray, memoryview],
    *,
    source_name: str = "<bytes>",
    options: Optional[Options] = None,
) -> Report:
    if isinstance(data, bytearray):
        data = bytes(data)
    return scan_buffer(data, source_name=source_name, options=options)


def preflight_path(
    path: PathLike,
    *,
    options: Optional[Options] = None,
) -> Report:
    p = os.fspath(path)
    name = str(path)
    size = os.path.getsize(p)
    if size == 0:
        return scan_buffer(b"", source_name=name, options=options)

    with open(p, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        return scan_buffer(mm, source_name=name, options=options)


def preflight(
    source: Union[bytes, bytearray, str, PathLike],
    *,
    options: Optional[Options] = None,
) -> Report:
    """Convenience API.

    A bytes-like object is scanned as a job.  A filesystem path is memory
    mapped; any other string is treated as PostScript/PJL text.
    """
    if isinstance(source, (bytes, bytearray, memoryview)):
        return preflight_bytes(bytes(source), options=options)

    if isinstance(source, (str, os.PathLike)):
        path = Path(source)
        try:
            if path.exists() and path.is_file():
                return preflight_path(path, options=options)
        except (OSError, ValueError):
            pass
        if isinstance(source, str):
            return preflight_bytes(source.encode("utf-8", "replace"), options=options)

    raise TypeError("source must be bytes, job text, or an existing file path")
