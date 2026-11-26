"""Binary-safe PostScript lexical tokenizer.

The tokenizer only locates tokens; it does not execute PostScript.  Expensive
string decoding is deferred until the symbolic stack actually needs a value.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Optional, Tuple

_WS = {9, 10, 11, 12, 13, 32}
_DELIMITERS = set(b"()<>[]{}/%")
_WS_RE = re.compile(rb"[ \t\n\r\f\v]+")
_TOKEN_RE = re.compile(rb"[^ \t\n\r\f\v()<>\[\]{}/%]+")


@dataclass
class Token:
    kind: str
    start: int
    end: int
    data_start: int = -1
    data_end: int = -1

    @property
    def length(self) -> int:
        return self.end - self.start


def is_ws(c: int) -> bool:
    return c in _WS


def _find_literal_end(buf: Any, start: int, end: int) -> int:
    """Return position of the unescaped closing ')' (start is '(')."""
    depth = 1
    i = start + 1
    while i < end:
        c = buf[i]
        if c == 92:  # backslash: do not let an escaped paren change depth
            i += 2
            continue
        if c == 40:  # '('
            depth += 1
        elif c == 41:  # ')'
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return end - 1


def _skip_comment(buf: Any, i: int, end: int) -> int:
    while i < end and buf[i] not in (10, 13):
        i += 1
    if i < end and buf[i] == 13:
        i += 1
        if i < end and buf[i] == 10:
            i += 1
    elif i < end and buf[i] == 10:
        i += 1
    return i


def read_token(buf: Any, i: int, end: int) -> Tuple[Optional[Token], int]:
    # Iteratively skip whitespace/comments.  A recursive call per comment line
    # would hit Python's recursion limit on CAD headers with ~1000 DSC lines.
    while i < end:
        ws = _WS_RE.match(buf, i, end)
        if ws is not None:
            i = ws.end()
        if i >= end:
            return None, end
        if buf[i] == 37:  # '%'
            i = _skip_comment(buf, i, end)
            continue
        break

    if i >= end:
        return None, end

    c = buf[i]

    if c == 40:  # '('
        close = _find_literal_end(buf, i, end)
        return (
            Token("string", i, close + 1, i + 1, close),
            close + 1,
        )

    if c == 60:  # '<'
        if i + 1 < end and buf[i + 1] == 60:  # '<<'
            return Token("ll", i, i + 2), i + 2
        if i + 1 < end and buf[i + 1] == 126:  # '<~'
            tilde = buf.find(b"~>", i + 2, end)
            if tilde < 0:
                return Token("ascii85", i, end, i + 2, end), end
            return (
                Token("ascii85", i, tilde + 2, i + 2, tilde),
                tilde + 2,
            )
        gt = buf.find(b">", i + 1, end)
        if gt < 0:
            gt = end
            data_end = end
            next_i = end
        else:
            data_end = gt
            next_i = gt + 1
        return Token("hex", i, next_i, i + 1, data_end), next_i

    if c == 62:  # '>'
        if i + 1 < end and buf[i + 1] == 62:
            return Token("rr", i, i + 2), i + 2
        return Token("regular", i, i + 1, i, i + 1), i + 1

    simple = {
        123: "lbrace",  # {
        125: "rbrace",  # }
        91: "lbracket",  # [
        93: "rbracket",  # ]
    }
    if c in simple:
        return Token(simple[c], i, i + 1), i + 1

    if c == 47:  # '/' or '//immediate-name'
        if i + 1 < end and buf[i + 1] == 47:
            m = _TOKEN_RE.match(buf, i + 2, end)
            j = m.end() if m is not None else i + 2
            # Treat //name as an immediately resolved executable name.
            return Token("regular", i, j, i + 2, j), j

        m = _TOKEN_RE.match(buf, i + 1, end)
        j = m.end() if m is not None else i + 1
        return Token("litname", i, j, i + 1, j), j

    m = _TOKEN_RE.match(buf, i, end)
    if m is not None:
        j = m.end()
        return Token("regular", i, j, i, j), j

    # Defensive progress for an unexpected delimiter.
    return Token("regular", i, i + 1, i, i + 1), i + 1
