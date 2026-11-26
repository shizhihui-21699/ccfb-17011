"""Safe decoders for PostScript literal, hexadecimal, and ASCII85 strings."""

from __future__ import annotations

import base64
from typing import Any, Tuple

from .symbols import Payload, Sym


class PayloadTooLarge(Exception):
    pass


class PayloadDecodeError(Exception):
    pass


_WS = {9, 10, 11, 12, 13, 32}
_HEX = {c: i for i, c in enumerate(b"0123456789abcdefABCDEF")}
_HEX.update({ord("A"): 10, ord("B"): 11, ord("C"): 12, ord("D"): 13, ord("E"): 14, ord("F"): 15})
# The dict comprehension above maps upper/lower incorrectly for A-F due values;
# rebuild it explicitly.
_HEX = {}
for _i, _c in enumerate(b"0123456789abcdef"):
    _HEX[_c] = _i
for _i, _c in enumerate(b"ABCDEF"):
    _HEX[_c] = 10 + _i


def _decode_literal(buf: Any, start: int, end: int, max_out: int) -> bytes:
    out = bytearray()
    p = start
    while p < end and len(out) < max_out:
        c = buf[p]
        if c != 92:  # backslash
            out.append(c)
            p += 1
            continue

        p += 1
        if p >= end:
            break
        e = buf[p]

        # Backslash-newline is a line continuation and contributes no byte.
        if e == 10:  # LF
            p += 1
            continue
        if e == 13:  # CR, optionally followed by LF
            p += 1
            if p < end and buf[p] == 10:
                p += 1
            continue

        if 48 <= e <= 55:  # octal digit
            digits = bytearray()
            for _ in range(3):
                if p >= end or not (48 <= buf[p] <= 55):
                    break
                digits.append(buf[p])
                p += 1
            try:
                out.append(int(digits.decode("ascii"), 8) & 0xFF)
            except ValueError:
                pass
            continue

        escapes = {
            ord("n"): 10,
            ord("r"): 13,
            ord("t"): 9,
            ord("b"): 8,
            ord("f"): 12,
            ord("\\"): 92,
            ord("("): 40,
            ord(")"): 41,
        }
        out.append(escapes.get(e, e))
        p += 1
    return bytes(out)


def _decode_hex(buf: Any, start: int, end: int, max_out: int) -> bytes:
    out = bytearray()
    high = -1
    p = start
    while p < end and len(out) < max_out:
        c = buf[p]
        p += 1
        if c in _WS:
            continue
        nib = _HEX.get(c)
        if nib is None:
            # PostScript hex strings contain only hex digits and whitespace.
            # Be lenient with odd printer generators but do not invent code.
            continue
        if high < 0:
            high = nib
        else:
            out.append((high << 4) | nib)
            high = -1
    if high >= 0 and len(out) < max_out:
        out.append(high << 4)
    return bytes(out)


def _decode_ascii85(buf: Any, start: int, end: int, max_out: int) -> bytes:
    """Lenient Adobe ASCII85 decoder for the content between <~ and ~>."""
    out = bytearray()
    group = []
    p = start

    def flush(final: bool = False) -> None:
        nonlocal group
        if not group:
            return
        if final:
            n = len(group)
            # Missing encoded chars are padded with ASCII 'u' (digit value 84).
            padded = group + [ord("u")] * (5 - n)
            value = 0
            for c in padded:
                value = value * 85 + (c - 33)
            raw = value.to_bytes(4, "big", signed=False)
            out.extend(raw[: max(0, n - 1)])
        elif len(group) == 5:
            value = 0
            for c in group:
                value = value * 85 + (c - 33)
            try:
                if value <= 0xFFFFFFFF:
                    out.extend(value.to_bytes(4, "big", signed=False))
            except OverflowError:
                # Malformed ASCII85 group; a real interpreter rejects it.
                pass
            group = []
        group = []

    while p < end and len(out) < max_out:
        c = buf[p]
        p += 1
        if c in _WS:
            continue
        if c == ord("z") and not group:
            out.extend(b"\0\0\0\0")
            continue
        if 33 <= c <= 117:
            group.append(c)
            if len(group) == 5:
                flush(False)
        # Ignore terminator-adjacent or unexpected bytes leniently.

    if len(out) < max_out:
        try:
            flush(True)
        except (OverflowError, ValueError):
            pass

    if len(out) > max_out:
        del out[max_out:]
    return bytes(out)


def decode_some(payload: Payload, max_out: int) -> bytes:
    """Decode at most max_out bytes from a payload."""
    if max_out <= 0:
        return b""

    if payload.kind == "bytes":
        data = payload.data or b""
        return data[:max_out]

    if payload.kind == "ref":
        if payload.encoding == "literal":
            return _decode_literal(payload.buf, payload.start, payload.end, max_out)
        if payload.encoding == "hex":
            return _decode_hex(payload.buf, payload.start, payload.end, max_out)
        if payload.encoding == "ascii85":
            return _decode_ascii85(payload.buf, payload.start, payload.end, max_out)
        raw = bytes(payload.buf[payload.start : payload.end])
        return raw[:max_out]

    if payload.kind == "composite" and payload.parts:
        out = bytearray()
        for part in payload.parts:
            remaining = max_out - len(out)
            if remaining <= 0:
                break
            out.extend(decode_some(part, remaining))
        return bytes(out[:max_out])

    return b""


def materialize(sym: Sym, limit: int = 4096) -> bytes:
    """Fill a short symbolic text prefix for a string symbol."""
    if sym.kind != "string":
        return sym.text(limit) or b""

    current = sym.value
    if isinstance(current, bytearray):
        return bytes(current[:limit])
    if isinstance(current, bytes) and sym.payload is None:
        return current[:limit]

    if sym.payload is not None:
        data = decode_some(sym.payload, limit + 1)
        truncated = len(data) > limit
        data = data[:limit]
        sym.value = data
        sym.truncated = sym.truncated or truncated
        return data

    if isinstance(current, bytes):
        return current[:limit]
    return b""


def decode_payload(payload: Payload, max_bytes: int) -> bytes:
    data = decode_some(payload, max_bytes + 1)
    if len(data) > max_bytes:
        raise PayloadTooLarge("encoded payload exceeds decode limit")
    return data


def full_decode(sym: Sym, max_bytes: int) -> bytes:
    """Decode a whole executable string, refusing oversized payloads."""
    if sym.payload is not None and sym.kind in ("string", "filter", "file"):
        return decode_payload(sym.payload, max_bytes)

    if sym.kind != "string":
        text = sym.text(max_bytes + 1) or b""
        if len(text) > max_bytes:
            raise PayloadTooLarge("symbol is too large")
        return text

    if sym.payload is None:
        value = sym.value
        if isinstance(value, bytearray):
            data = bytes(value)
        elif isinstance(value, bytes):
            data = value
        else:
            data = b""
        if len(data) > max_bytes:
            raise PayloadTooLarge("string is too large")
        return data

    data = decode_some(sym.payload, max_bytes + 1)
    if len(data) > max_bytes:
        raise PayloadTooLarge("encoded payload exceeds decode limit")
    return data


def try_base64_ascii85(raw: bytes) -> bytes:
    """Compatibility helper for tests/tools that prefer the stdlib decoder."""
    return base64.a85decode(raw, adobe=False, ignorechars=b" \t\r\n\f\v")
