"""Parser for Printer Job Language (PJL) filesystem commands."""

from __future__ import annotations

import re
from typing import Any, List, Optional, Tuple

from .analyzer import Context, evidence_at, line_column
from .model import GENERIC_FS_RULE, PJL_RULES, Report

_PJL_RE = re.compile(rb"^@PJL(?:[ \t]+([A-Za-z][A-Za-z0-9_]*))?(?:[ \t]+(.*))?$", re.IGNORECASE)
_LANG_RE = re.compile(rb"LANGUAGE\s*=\s*([A-Za-z0-9_]+)", re.IGNORECASE)


def _read_line(buf: Any, pos: int, end: int) -> Tuple[bytes, int, int]:
    """Return line bytes (without EOL), line start, and position after EOL."""
    lf = buf.find(b"\n", pos, end)
    cr = buf.find(b"\r", pos, end)
    candidates = [x for x in (lf, cr) if x >= 0]
    line_end = min(candidates) if candidates else end
    raw = bytes(buf[pos:line_end])
    after = line_end
    if after < end and buf[after] == 13:
        after += 1
        if after < end and buf[after] == 10:
            after += 1
    elif after < end and buf[after] == 10:
        after += 1
    return raw, line_end, after


def _extract_named_value(rest: bytes) -> str:
    m = re.search(rb"\b(?:NAME|VOLUME)\s*=\s*", rest, re.IGNORECASE)
    if not m:
        return ""
    p = m.end()
    while p < len(rest) and rest[p] in (32, 9):
        p += 1
    if p >= len(rest):
        return ""

    if rest[p] in (34, 39):  # quote
        q = rest[p]
        p += 1
        out = bytearray()
        while p < len(rest) and rest[p] != q:
            if rest[p] == 92 and p + 1 < len(rest):
                # Printer paths use backslash as a separator; preserve it while
                # still consuming an escaped quote as part of the value.
                out.append(92)
                out.append(rest[p + 1])
                p += 2
            else:
                out.append(rest[p])
                p += 1
        return out.decode("utf-8", "replace")

    end = p
    while end < len(rest) and rest[end] not in (32, 9, 59):  # whitespace or ';'
        end += 1
    return rest[p:end].decode("utf-8", "replace")


def _add_pjl_finding(
    report: Report,
    ctx: Context,
    buf: Any,
    start: int,
    end: int,
    rule_id: str,
    title: str,
    reason: str,
    severity: str,
    category: str,
    target: str,
) -> None:
    key = (rule_id, int(start), 0, target[:120], "pjl")
    if key in ctx.seen:
        return
    ctx.seen.add(key)
    line, col = line_column(buf, start)
    from .model import Finding

    report.findings.append(
        Finding(
            rule_id=rule_id,
            title=title,
            reason=reason,
            severity=severity,
            category=category,
            action="block",
            source="pjl",
            offset=start,
            line=line,
            column=col,
            layer=0,
            evidence=evidence_at(buf, start, end),
            target=target[:1024],
        )
    )


def scan_pjl_segment(
    buf: Any,
    start: int,
    end: int,
    report: Report,
    ctx: Context,
) -> List[Tuple[int, int]]:
    """Scan a UEL-delimited PJL segment.

    Returns PostScript byte ranges introduced by @PJL ENTER LANGUAGE=POSTSCRIPT
    or by a %!PS marker after the PJL header.
    """
    report.scanned_pjl_segments += 1
    ranges: List[Tuple[int, int]] = []
    pos = start
    pjl_header_done = False

    while pos < end:
        # Skip empty EOL bytes.
        if buf[pos] in (10, 13):
            pos += 1
            continue

        line, line_end, after_eol = _read_line(buf, pos, end)
        stripped = line.lstrip(b" \t")
        leading = len(line) - len(stripped)
        cmd_pos = pos + leading

        if not stripped:
            pos = after_eol
            continue

        m = _PJL_RE.match(stripped)
        if not m or not stripped[:4].upper().startswith(b"@PJL"):
            # PJL header has ended.  A PostScript signature may begin here.
            body_start = pos
            probe = bytes(buf[pos : min(end, pos + 64)]).lstrip()
            if probe.startswith(b"%!PS") or b"POSTSCRIPT" in probe[:64].upper():
                ranges.append((body_start, end))
            break

        pjl_header_done = True
        cmd_b = (m.group(1) or b"").upper()
        rest = m.group(2) or b""

        if cmd_b == b"ENTER":
            lang_m = _LANG_RE.search(rest)
            lang = lang_m.group(1).upper() if lang_m else b""
            body_start = after_eol
            probe = bytes(buf[body_start : min(end, body_start + 64)]).lstrip()
            if lang == b"POSTSCRIPT" or lang == b"PS" or probe.startswith(b"%!PS"):
                ranges.append((body_start, end))
            # Commands after ENTER are job-language data, not PJL.
            break

        if cmd_b.startswith(b"FS"):
            target = _extract_named_value(rest)
            rule = PJL_RULES.get(cmd_b.decode("ascii", "ignore"))
            if rule is None:
                rule = GENERIC_FS_RULE
            detail = rule.reason
            if target:
                detail += f" Named object/volume: {target!r}."
            _add_pjl_finding(
                report,
                ctx,
                buf,
                cmd_pos,
                min(end, line_end + 1),
                rule.id,
                rule.title,
                detail,
                rule.severity,
                rule.category,
                target,
            )

        pos = after_eol
        if cmd_b == b"FSDOWNLOAD":
            size_m = re.search(rb"\bSIZE\s*=\s*(\d+)", rest, re.IGNORECASE)
            if size_m:
                try:
                    blob_size = int(size_m.group(1))
                    pos = min(end, after_eol + blob_size)
                except ValueError:
                    pass

    return ranges
