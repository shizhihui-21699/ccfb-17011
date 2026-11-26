"""Lightweight flow/symbolic execution for PostScript jobs."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from . import stack_effects
from .encoding import PayloadTooLarge, full_decode, materialize
from .model import (
    ENCODED_EXEC_RULE,
    ENCODED_LIMIT_RULE,
    PS_RULES,
    Finding,
    Report,
    Rule,
)
from .symbols import Env, Payload, Sym
from .tokens import Token, read_token


@dataclass
class Options:
    max_stack: int = 1024
    keep_stack: int = 512
    max_name_bytes: int = 256
    symbol_prefix: int = 4096
    max_nested_bytes: int = 32 * 1024 * 1024
    max_depth: int = 6
    inline_proc_bytes: int = 4096


@dataclass
class Context:
    report: Report
    options: Options
    seen: Set[Tuple[Any, ...]]
    active_procs: Set[Tuple[int, int]]
    decoded_hashes: Set[str]
    by_key: Dict[Tuple[Any, ...], Finding] = field(default_factory=dict)

    @classmethod
    def new(cls, report: Report, options: Optional[Options] = None) -> "Context":
        return cls(report, options or Options(), set(), set(), set(), {})


_NUMBER_RE = re.compile(rb"^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$")
_INT_RE = re.compile(rb"^[+-]?\d+$")
_EEXEC_END_RE = re.compile(rb"\bcleartomark\b")
_INT_CACHE: Dict[int, Sym] = {i: Sym(kind="int", value=i) for i in range(-32, 4097)}


def line_column(buf: Any, pos: int) -> Tuple[int, int]:
    try:
        newline_count = int(buf.count(b"\n", 0, pos))
    except AttributeError:
        # mmap.mmap exposes find/rfind but not count(); a memoryview slice is
        # non-copying and its count accepts an integer byte value.
        view = buf if isinstance(buf, memoryview) else memoryview(buf)
        newline_count = int(view[:pos].count(10))
    line = newline_count + 1
    try:
        last_nl = int(buf.rfind(b"\n", 0, pos))
    except (TypeError, ValueError, AttributeError):
        last_nl = -1
    return line, pos - last_nl


def evidence_at(buf: Any, pos: int, end: int, width: int = 220) -> str:
    try:
        line_start = int(buf.rfind(b"\n", 0, pos)) + 1
        line_end = int(buf.find(b"\n", pos, end))
        if line_end < 0:
            line_end = end
        if line_end - line_start > width:
            a = max(line_start, pos - width // 2)
            b = min(line_end, pos + width // 2)
            raw = b"..." + bytes(buf[a:b]) + b"..."
        else:
            raw = bytes(buf[line_start:line_end])
        text = repr(raw)[2:-1]
        return text[:width]
    except Exception:
        return ""


def decode_target(data: bytes) -> str:
    for enc in ("utf-8", "gb18030", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return repr(data)


def sym_target(sym: Optional[Sym], options: Options) -> str:
    if sym is None:
        return ""
    data = materialize(sym, 2048)
    if not data and sym.value is not None:
        t = sym.text(2048)
        data = t or b""
    text = decode_target(data)
    # Abstract "n string" scratch buffers are often zero-filled and sit near a
    # filenameforall sink.  Trailing NULs are not useful target evidence.
    return text.replace("\x00", "").strip()


class PsAnalyzer:
    def __init__(
        self,
        buf: Any,
        ctx: Context,
        *,
        env: Optional[Env] = None,
        depth: int = 0,
        source: str = "postscript",
    ) -> None:
        self.buf = buf
        self.ctx = ctx
        self.options = ctx.options
        self.report = ctx.report
        self.env = env or Env()
        self.depth = depth
        self.source = source
        self.region_end = 0
        self.pending_jump: Optional[int] = None

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------
    def add_rule(
        self,
        rule: Rule,
        pos: int,
        end: int,
        *,
        action: str = "block",
        target: str = "",
        alias: str = "",
        encoding: str = "",
        detail_reason: str = "",
    ) -> None:
        line, col = line_column(self.buf, pos)
        key = (rule.id, int(pos), self.depth)
        if key in self.ctx.seen:
            existing = self.ctx.by_key.get(key)
            if existing is not None:
                if target and not existing.target:
                    existing.target = target[:1024]
                if alias and not existing.alias:
                    existing.alias = alias.decode("utf-8", "replace") if isinstance(alias, bytes) else str(alias)
            return
        self.ctx.seen.add(key)
        alias_text = alias.decode("utf-8", "replace") if isinstance(alias, bytes) else str(alias)
        finding = Finding(
            rule_id=rule.id,
            title=rule.title,
            reason=detail_reason or rule.reason,
            severity=rule.severity,
            category=rule.category,
            action=action,
            source=self.source,
            offset=int(pos),
            line=line,
            column=col,
            layer=self.depth,
            evidence=evidence_at(self.buf, pos, end),
            target=target[:1024],
            alias=alias_text,
            encoding=encoding,
        )
        self.ctx.by_key[key] = finding
        self.report.findings.append(finding)

    # ------------------------------------------------------------------
    # Main scan
    # ------------------------------------------------------------------
    def analyze(
        self,
        start: int = 0,
        end: Optional[int] = None,
        stack: Optional[List[Sym]] = None,
        stop_on_rbrace: bool = False,
    ) -> int:
        if end is None:
            end = len(self.buf)
        if stack is None:
            stack = []

        previous_region_end = self.region_end
        self.region_end = end
        i = start
        try:
            while i < end:
                tok, next_i = read_token(self.buf, i, end)
                if tok is None:
                    break
                i = next_i

                if tok.kind == "rbrace":
                    if stop_on_rbrace:
                        return i
                    continue

                if tok.kind == "lbrace":
                    body_start = tok.end
                    body_stack: List[Sym] = []
                    # Procedure bodies are collected without executing them at
                    # definition time.  Use a discarded transaction so a
                    # redefinition inside dead code cannot shadow built-ins for
                    # the rest of the outer scan.
                    parent_env = self.env
                    self.env = parent_env.fork_transaction()
                    try:
                        after = self.analyze(
                            body_start,
                            end,
                            body_stack,
                            stop_on_rbrace=True,
                        )
                    finally:
                        self.env = parent_env
                    close_pos = max(body_start, after - 1)
                    stack.append(Sym.proc(body_start, close_pos))
                    i = after
                    self._trim(stack)
                    continue

                self.handle_token(tok, stack)

                if self.pending_jump is not None:
                    i = max(i, self.pending_jump)
                    self.pending_jump = None

                if (
                    tok.kind == "regular"
                    and tok.end - tok.start == 5
                    and bytes(self.buf[tok.start : tok.end]) == b"eexec"
                ):
                    end_match = _EEXEC_END_RE.search(self.buf, i, end)
                    if end_match is not None:
                        # Encrypted eexec font data.  Resume at plaintext
                        # cleartomark; code after a fake marker is still scanned.
                        i = end_match.end()

                self._trim(stack)

            return i
        finally:
            self.region_end = previous_region_end

    def _trim(self, stack: List[Sym]) -> None:
        max_stack = self.options.max_stack
        if len(stack) > max_stack:
            keep = self.options.keep_stack
            del stack[: max(0, len(stack) - keep)]

    # ------------------------------------------------------------------
    # Token dispatch
    # ------------------------------------------------------------------
    def handle_token(self, tok: Token, stack: List[Sym]) -> None:
        kind = tok.kind

        if kind == "ll":
            stack.append(Sym.mark("dict"))
            return
        if kind == "rr":
            self.close_dict(stack)
            return
        if kind == "lbracket":
            stack.append(Sym.mark("array"))
            return
        if kind == "rbracket":
            self.close_array(stack)
            return

        if kind == "litname":
            name = self._short_slice(tok.data_start, tok.data_end)
            stack.append(Sym.name(name, executable=False))
            return

        if kind in ("string", "hex", "ascii85"):
            encoding = {"string": "literal", "hex": "hex", "ascii85": "ascii85"}[kind]
            payload = Payload.ref(self.buf, tok.data_start, tok.data_end, encoding)
            sym = Sym.string(b"", payload=payload)
            materialize(sym, self.options.symbol_prefix)
            stack.append(sym)
            return

        if kind != "regular":
            return

        raw_len = tok.data_end - tok.data_start
        if raw_len <= self.options.max_name_bytes:
            raw = bytes(self.buf[tok.data_start : tok.data_end])
        else:
            # A very long regular token is almost always encoded/font data.
            # It cannot be a built-in storage operator, so avoid copying it.
            stack.append(Sym.unknown())
            return

        num = self._parse_number(raw)
        if num is not None:
            stack.append(num)
            return

        if raw == b"true":
            stack.append(Sym.boolean(True))
            return
        if raw == b"false":
            stack.append(Sym.boolean(False))
            return
        if raw == b"null":
            stack.append(Sym(kind="null"))
            return

        env_sym = self.env.lookup(raw)
        if env_sym is not None:
            if env_sym.kind == "proc" or env_sym.kind == "operator" or env_sym.executable:
                self.call_value(env_sym, tok.start, tok.end, stack, alias_name=raw)
                return

            # Strict PostScript would push a literal name alias such as
            # ``/steal /file def``; attackers commonly follow it with cvx/exec
            # or dictionary manipulation.  Such an executable source reference
            # to a storage-operator name is itself a blocking alias indicator.
            alias_target = env_sym.value if env_sym.kind == "name" else None
            if isinstance(alias_target, bytes) and alias_target in PS_RULES:
                self.call_builtin(
                    alias_target,
                    tok.start,
                    tok.end,
                    stack,
                    danger=PS_RULES[alias_target],
                    alias=raw,
                )
                return

            stack.append(env_sym.clone())
            return

        self.call_builtin(raw, tok.start, tok.end, stack)

    def _short_slice(self, start: int, end: int) -> bytes:
        if end - start > self.options.max_name_bytes:
            return bytes(self.buf[start : start + self.options.max_name_bytes])
        return bytes(self.buf[start:end])

    @staticmethod
    def _parse_number(raw: bytes) -> Optional[Sym]:
        if not raw:
            return None
        first = raw[0]
        looks_numeric = 48 <= first <= 57 or first in (43, 45, 46)
        if not looks_numeric:
            return None

        if _INT_RE.match(raw):
            try:
                value = int(raw)
                cached = _INT_CACHE.get(value)
                return cached if cached is not None else Sym.integer(value)
            except ValueError:
                return None
        if b"#" in raw and len(raw) < 64:
            try:
                sign = 1
                text = raw
                if text[:1] == b"-":
                    sign = -1
                    text = text[1:]
                elif text[:1] == b"+":
                    text = text[1:]
                base_b, digits = text.split(b"#", 1)
                base = int(base_b)
                value = int(digits, base) * sign
                return Sym.integer(value)
            except (ValueError, TypeError):
                return None
        if _NUMBER_RE.match(raw):
            return Sym(kind="real")
        return None

    # ------------------------------------------------------------------
    # Values / aliases
    # ------------------------------------------------------------------
    def call_value(
        self,
        sym: Sym,
        pos: int,
        end: int,
        stack: List[Sym],
        *,
        alias_name: bytes = b"",
    ) -> None:
        if sym.kind == "proc":
            self.invoke_proc(sym, pos, stack)
            return

        if sym.kind == "string" and sym.executable:
            self.execute_string(sym, pos, end)
            return

        if sym.kind in ("operator", "name"):
            name = sym.value if isinstance(sym.value, bytes) else b""
            self.call_builtin(
                name,
                pos,
                end,
                stack,
                danger=sym.danger,
                alias=alias_name or (sym.label if sym.label != name else b""),
            )
            return

        # Literal objects encountered by execution are pushed back.
        stack.append(sym.clone())

    def builtin_sym(self, name: bytes) -> Sym:
        rule = PS_RULES.get(name)
        return Sym.operator(name, danger=rule)

    def call_builtin(
        self,
        name: bytes,
        pos: int,
        end: int,
        stack: List[Sym],
        *,
        danger: Optional[Rule] = None,
        alias: bytes = b"",
    ) -> None:
        rule = danger or PS_RULES.get(name)
        if rule is not None:
            target = self.danger_target(rule.id, stack)
            alias_text = alias if alias and alias != name else b""
            self.add_rule(rule, pos, end, target=target, alias=alias_text)
            self.consume_danger_args(rule.id, stack)
            return

        # Dictionary/file names commonly used to reach/get/redefine operators.
        if name == b"currentfile":
            stack.append(Sym(kind="file", label=b"currentfile"))
            return
        if name in (b"systemdict", b"userdict", b"globaldict", b"statusdict", b"errordict"):
            stack.append(Sym.dictionary(name))
            return

        if self.handle_filter_op(name, pos, end, stack):
            return
        if self.handle_stack_op(name, pos, end, stack):
            return
        if self.handle_type_op(name, pos, end, stack):
            return
        if self.handle_string_op(name, pos, end, stack):
            return
        if self.handle_dict_op(name, pos, end, stack):
            return
        if self.handle_control_op(name, pos, end, stack):
            return

        effect = stack_effects.effect(name)
        if effect is not None:
            pop_n, push_n = effect
            for _ in range(pop_n):
                self.spop(stack)
            for _ in range(push_n):
                stack.append(Sym.unknown())
            return

        # Unknown built-in/procedure: leave the abstract stack alone except for
        # the global cap.  Aliases and dictionary state have already been kept.

    @staticmethod
    def spop(stack: List[Sym]) -> Sym:
        return stack.pop() if stack else Sym.unknown()

    # ------------------------------------------------------------------
    # Dangerous operations
    # ------------------------------------------------------------------
    def danger_target(self, rule_id: str, stack: List[Sym]) -> str:
        try:
            if rule_id == "PS_FILE_OPEN":
                if len(stack) >= 2 and stack[-2].kind == "string":
                    return sym_target(stack[-2], self.options)
                for s in reversed(stack[-3:]):
                    if s.kind == "string":
                        return sym_target(s, self.options)
                return ""

            if rule_id == "PS_FILE_RENAME" and len(stack) >= 2:
                old = sym_target(stack[-2], self.options)
                new = sym_target(stack[-1], self.options)
                if old or new:
                    return f"{old} -> {new}"

            if rule_id == "PS_FILE_ENUM":
                vals = []
                for s in reversed(stack[-5:]):
                    if s.kind not in ("string", "name"):
                        continue
                    v = sym_target(s, self.options)
                    if not v:
                        continue
                    vals.append(v)
                    if any(ch in v for ch in "*?\\/:"):
                        return "pattern=" + v
                if vals:
                    return "patterns/callbacks=" + " | ".join(vals[:3])
                return ""

            if stack:
                return sym_target(stack[-1], self.options)
        except Exception:
            return ""
        return ""

    def consume_danger_args(self, rule_id: str, stack: List[Sym]) -> None:
        if rule_id == "PS_FILE_OPEN":
            for _ in range(2):
                self.spop(stack)
            stack.append(Sym(kind="file", label=b"printer-file"))
        elif rule_id in ("PS_FILE_DELETE", "PS_FILE_STATUS", "PS_FILE_RUN"):
            self.spop(stack)
        elif rule_id == "PS_FILE_RENAME":
            for _ in range(2):
                self.spop(stack)
        elif rule_id == "PS_FILE_ENUM":
            for _ in range(3):
                self.spop(stack)

    # ------------------------------------------------------------------
    # Filter streams
    # ------------------------------------------------------------------
    def handle_filter_op(self, name: bytes, pos: int, end: int, stack: List[Sym]) -> bool:
        if name != b"filter":
            return False

        filter_name = self.spop(stack)
        if filter_name.kind == "dict":
            filter_name = self.spop(stack)
        source = self.spop(stack)

        raw_name = filter_name.value if isinstance(filter_name.value, bytes) else b""
        encoding = {
            b"ASCII85Decode": "ascii85",
            b"ASCIIHexDecode": "hex",
        }.get(raw_name)

        sym = Sym(kind="filter", value=raw_name or b"filter", executable=True)

        # Inline currentfile encoded streams begin after the complete header
        # line; cvx/exec commonly follows filter on that same line.
        if encoding and source.kind in ("file", "unknown"):
            search_from = end
            region_end = self.region_end or len(self.buf)
            lf = self.buf.find(b"\n", search_from, region_end)
            cr = self.buf.find(b"\r", search_from, region_end)
            candidates = [x for x in (lf, cr) if x >= 0]
            if candidates:
                eol = min(candidates)
                p = eol + 1
                if self.buf[eol] == 13 and p < region_end and self.buf[p] == 10:
                    p += 1
            else:
                p = region_end
            start = p
            if encoding == "ascii85":
                marker = self.buf.find(b"~>", start, region_end)
                data_end = marker if marker >= 0 else region_end
            else:
                marker = self.buf.find(b">", start, region_end)
                data_end = marker if marker >= 0 else region_end
            sym.payload = Payload.ref(self.buf, start, data_end, encoding)
        elif encoding and source.kind == "string":
            # The lexical string may already have decoded hex/ascii85; this
            # preserves simple raw encoded-string cases without double decode.
            sym.payload = self.as_payload(source)

        stack.append(sym)
        return True

    # ------------------------------------------------------------------
    # Stack operations
    # ------------------------------------------------------------------
    def handle_stack_op(self, name: bytes, pos: int, end: int, stack: List[Sym]) -> bool:
        if name == b"pop":
            self.spop(stack)
            return True
        if name == b"exch":
            b = self.spop(stack)
            a = self.spop(stack)
            stack.append(b)
            stack.append(a)
            return True
        if name == b"dup":
            if stack:
                stack.append(stack[-1].clone())
            return True
        if name == b"copy":
            n_sym = self.spop(stack)
            n = n_sym.value if n_sym.kind == "int" else None
            if isinstance(n, int) and 0 <= n <= len(stack):
                stack.extend(s.clone() for s in stack[-n:])
            return True
        if name == b"index":
            i_sym = self.spop(stack)
            i = i_sym.value if i_sym.kind == "int" else None
            if isinstance(i, int) and i >= 0 and i < len(stack):
                stack.append(stack[-1 - i].clone())
            else:
                stack.append(Sym.unknown())
            return True
        if name == b"roll":
            j_sym = self.spop(stack)
            n_sym = self.spop(stack)
            j = j_sym.value if j_sym.kind == "int" else 0
            n = n_sym.value if n_sym.kind == "int" else 0
            if isinstance(n, int) and isinstance(j, int) and 0 < n <= len(stack):
                segment = stack[-n:]
                del stack[-n:]
                shift = (-j) % n
                segment = segment[shift:] + segment[:shift]
                stack.extend(segment)
            return True
        if name == b"clear":
            stack.clear()
            return True
        if name == b"count":
            stack.append(Sym.integer(len(stack)))
            return True
        if name in (b"aload",):
            arr = self.spop(stack)
            if arr.kind == "array" and arr.items is not None:
                stack.extend(arr.items)
                stack.append(arr)
            else:
                stack.append(Sym.unknown())
            return True
        if name == b"astore":
            arr = self.spop(stack)
            if arr.kind == "array" and arr.items is not None:
                n = len(arr.items)
                vals = [self.spop(stack) for _ in range(n)]
                arr.items = list(reversed(vals))
                stack.append(arr)
            return True
        return False

    def close_array(self, stack: List[Sym]) -> None:
        items: List[Sym] = []
        while stack and not (stack[-1].kind == "mark" and stack[-1].value == "array"):
            items.append(stack.pop())
        if stack:
            stack.pop()  # mark
        items.reverse()
        stack.append(Sym(kind="array", items=items))

    def close_dict(self, stack: List[Sym]) -> None:
        pairs: List[Sym] = []
        while stack and not (stack[-1].kind == "mark" and stack[-1].value == "dict"):
            pairs.append(stack.pop())
        if stack:
            stack.pop()  # mark
        entries = {}
        # pairs were popped top-first: value_n,key_n,...; reverse to normal.
        pairs.reverse()
        for i in range(0, len(pairs) - 1, 2):
            key = pairs[i]
            value = pairs[i + 1]
            kn = key.value if key.kind == "name" and isinstance(key.value, bytes) else None
            if kn:
                entries[kn] = value
        stack.append(Sym(kind="dict", entries=entries))

    # ------------------------------------------------------------------
    # Type/conversion operations
    # ------------------------------------------------------------------
    def handle_type_op(self, name: bytes, pos: int, end: int, stack: List[Sym]) -> bool:
        if name == b"cvn":
            s = self.spop(stack)
            data = self.full_text(s, self.options.max_name_bytes)
            if data:
                stack.append(Sym.name(data, executable=False))
            else:
                stack.append(Sym.unknown())
            return True

        if name == b"cvx":
            s = self.spop(stack)
            materialize(s, self.options.symbol_prefix)
            stack.append(s.with_executable(True))
            return True

        if name == b"cvlit":
            s = self.spop(stack)
            stack.append(s.with_executable(False))
            return True

        if name == b"cvi":
            s = self.spop(stack)
            if s.kind == "int":
                stack.append(s)
                return True
            data = materialize(s, 64)
            m = _INT_RE.match(data.strip())
            if m:
                try:
                    stack.append(Sym.integer(int(m.group(0))))
                    return True
                except ValueError:
                    pass
            stack.append(Sym.unknown())
            return True

        if name == b"cvr":
            self.spop(stack)
            stack.append(Sym(kind="real"))
            return True

        if name == b"cvs":
            dest = self.spop(stack)
            src = self.spop(stack)
            text = src.text(self.options.symbol_prefix) or materialize(src, 256)
            out = Sym.string(text or b"")
            out.size = dest.size if dest.kind == "string" else len(text or b"")
            stack.append(out)
            return True

        return False

    def full_text(self, sym: Sym, limit: int) -> bytes:
        try:
            data = full_decode(sym, limit)
            return data
        except PayloadTooLarge:
            return materialize(sym, limit)
        except Exception:
            return materialize(sym, limit)

    # ------------------------------------------------------------------
    # String operations
    # ------------------------------------------------------------------
    def handle_string_op(self, name: bytes, pos: int, end: int, stack: List[Sym]) -> bool:
        if name == b"concatstrings":
            b = self.spop(stack)
            a = self.spop(stack)
            ta = materialize(a, self.options.symbol_prefix)
            tb = materialize(b, self.options.symbol_prefix)
            value = (ta + tb)[: self.options.symbol_prefix]
            payload = Payload.composite([self.as_payload(a), self.as_payload(b)])
            truncated = a.truncated or b.truncated or len(ta) + len(tb) > len(value)
            stack.append(Sym.string(value, payload=payload, truncated=truncated))
            return True

        if name == b"string":
            n = self.spop(stack)
            size = n.value if n.kind == "int" and isinstance(n.value, int) else None
            if size is None:
                stack.append(Sym(kind="string", value=bytearray(), size=None))
            else:
                stack.append(Sym.mutable_string(size, tracked=min(size, 1024)))
            return True

        if name == b"length":
            s = self.spop(stack)
            if isinstance(s.size, int):
                stack.append(Sym.integer(s.size))
            else:
                data = materialize(s, self.options.symbol_prefix)
                stack.append(Sym.integer(len(data)))
            return True

        if name == b"get":
            key = self.spop(stack)
            container = self.spop(stack)
            stack.append(self.op_get(container, key))
            return True

        if name == b"put":
            value = self.spop(stack)
            key = self.spop(stack)
            container = self.spop(stack)
            self.op_put(container, key, value)
            return True

        if name == b"getinterval":
            count = self.spop(stack)
            start = self.spop(stack)
            source = self.spop(stack)
            start_i = start.value if start.kind == "int" else 0
            count_i = count.value if count.kind == "int" else None
            data = self.full_text(source, 64 * 1024)
            if isinstance(start_i, int) and isinstance(count_i, int):
                piece = data[start_i : start_i + count_i]
                stack.append(Sym.string(piece))
            else:
                stack.append(Sym.unknown())
            return True

        if name == b"putinterval":
            source = self.spop(stack)
            index = self.spop(stack)
            target = self.spop(stack)
            idx = index.value if index.kind == "int" and isinstance(index.value, int) else 0
            src = materialize(source, 4096)
            if target.kind == "string" and isinstance(target.value, bytearray):
                for j, b in enumerate(src):
                    if 0 <= idx + j < len(target.value):
                        target.value[idx + j] = b
            return True

        if name in (b"search", b"anchorsearch"):
            seek = self.spop(stack)
            source = self.spop(stack)
            needle = materialize(seek, 256)
            hay = materialize(source, self.options.symbol_prefix)
            idx = hay.find(needle)
            if idx >= 0:
                if name == b"search":
                    stack.append(Sym.string(hay[:idx]))
                    stack.append(Sym.string(hay[idx:]))
                else:
                    stack.append(Sym.string(hay[len(needle) :]))
                stack.append(Sym.string(needle))
                stack.append(Sym.boolean(True))
            else:
                stack.append(source.clone())
                stack.append(Sym.boolean(False))
            return True

        if name == b"token":
            source = self.spop(stack)
            data = self.full_text(source, 64 * 1024)
            stripped = data.lstrip()
            # Very small symbolic token model: recognize /name, (string), and
            # a leading regular token.
            if stripped.startswith(b"/"):
                rest = stripped[1:]
                token = rest.split()[0] if rest.split() else b""
                stack.append(Sym.string(data[: len(data) - len(stripped)]))
                stack.append(Sym.name(token, executable=False))
                stack.append(Sym.boolean(True))
            else:
                parts = stripped.split(None, 1)
                if parts:
                    token = parts[0]
                    remaining = parts[1] if len(parts) > 1 else b""
                    stack.append(Sym.string(remaining))
                    num = self._parse_number(token)
                    stack.append(num or Sym.name(token, executable=True))
                    stack.append(Sym.boolean(True))
                else:
                    stack.append(source.clone())
                    stack.append(Sym.boolean(False))
            return True

        return False

    @staticmethod
    def as_payload(sym: Sym) -> Payload:
        if sym.payload is not None:
            return sym.payload
        v = sym.value
        if isinstance(v, bytearray):
            return Payload.of_bytes(bytes(v))
        if isinstance(v, bytes):
            return Payload.of_bytes(v)
        return Payload.of_bytes(sym.text(4096) or b"")

    def op_get(self, container: Sym, key: Sym) -> Sym:
        if container.kind == "string" and key.kind == "int":
            idx = key.value
            v = container.value
            if isinstance(idx, int) and isinstance(v, (bytes, bytearray)) and 0 <= idx < len(v):
                return Sym.integer(v[idx])
            return Sym.unknown()

        if container.kind == "array" and key.kind == "int":
            idx = key.value
            items = container.items or []
            if isinstance(idx, int) and 0 <= idx < len(items):
                return items[idx].clone()
            return Sym.unknown()

        key_name = key.value if key.kind == "name" and isinstance(key.value, bytes) else None

        if container.kind == "dict" and container.entries is not None and key_name is not None:
            if key_name in container.entries:
                return container.entries[key_name].clone()

        # systemdict /file get, or an unknown dictionary/container plus a
        # well-known operator key.
        if key_name is not None:
            env_sym = self.env.lookup(key_name)
            if env_sym is not None and (env_sym.danger is not None or env_sym.kind == "operator"):
                return env_sym.clone()
            if key_name in PS_RULES or key_name in stack_effects.EFFECTS:
                return self.builtin_sym(key_name)

        return Sym.unknown()

    def op_put(self, container: Sym, key: Sym, value: Sym) -> None:
        if container.kind == "string" and key.kind == "int" and value.kind == "int":
            idx = key.value
            ch = value.value
            v = container.value
            if (
                isinstance(idx, int)
                and isinstance(ch, int)
                and isinstance(v, bytearray)
                and 0 <= idx < len(v)
            ):
                v[idx] = ch & 0xFF
            return

        key_name = key.value if key.kind == "name" and isinstance(key.value, bytes) else None
        if key_name is None:
            key_name = materialize(key, self.options.max_name_bytes) or None

        if container.kind == "dict" and container.entries is not None and key_name:
            container.entries[key_name] = value

        # Conservative alias tracking for systemdict/userdict/unknown dicts.
        if key_name:
            self.env.define_global(key_name, value)

    # ------------------------------------------------------------------
    # Dictionary operations
    # ------------------------------------------------------------------
    def handle_dict_op(self, name: bytes, pos: int, end: int, stack: List[Sym]) -> bool:
        if name == b"def" or name == b"store":
            value = self.spop(stack)
            key = self.spop(stack)
            kn = key.value if key.kind == "name" and isinstance(key.value, bytes) else None
            if kn:
                value.defined_at = pos
                if name == b"def":
                    self.env.define(kn, value)
                else:
                    self.env.define_global(kn, value)
            return True

        if name == b"load":
            key = self.spop(stack)
            kn = key.value if key.kind in ("name", "operator") and isinstance(key.value, bytes) else None
            if kn is None:
                kn = materialize(key, self.options.max_name_bytes)
            if kn:
                found = self.env.lookup(kn)
                if found is not None:
                    stack.append(found.clone())
                else:
                    stack.append(self.builtin_sym(kn))
            else:
                stack.append(Sym.unknown())
            return True

        if name == b"get":
            # get is shared with strings and handled in handle_string_op? It
            # is not; keep this fallback unreachable because string op handles.
            key = self.spop(stack)
            container = self.spop(stack)
            stack.append(self.op_get(container, key))
            return True

        if name in (b"put", b"forceput", b".forceput"):
            # put is handled in string ops because strings also use it. Keep
            # this branch for readability if ordering changes.
            value = self.spop(stack)
            key = self.spop(stack)
            container = self.spop(stack)
            self.op_put(container, key, value)
            return True

        if name == b"known":
            key = self.spop(stack)
            container = self.spop(stack)
            kn = key.value if key.kind == "name" else None
            exists = False
            if container.kind == "dict" and container.entries is not None and kn:
                exists = kn in container.entries
            stack.append(Sym.boolean(exists))
            return True

        if name == b"begin":
            d = self.spop(stack)
            self.env.push_dictionary(d.entries if d.kind == "dict" else None)
            return True

        if name == b"end":
            self.env.pop()
            return True

        if name == b"dict":
            n = self.spop(stack)
            label = b""
            stack.append(Sym.dictionary(label))
            return True

        return False

    # ------------------------------------------------------------------
    # Execution / control
    # ------------------------------------------------------------------
    def handle_control_op(self, name: bytes, pos: int, end: int, stack: List[Sym]) -> bool:
        if name == b"exec":
            sym = self.spop(stack)
            self.call_exec(sym, pos, end, stack)
            return True

        if name == b"if":
            proc = self.spop(stack)
            condition = self.spop(stack)
            if proc.kind == "proc":
                if condition.kind == "bool" and condition.value is False:
                    return True
                speculative = not (condition.kind == "bool" and condition.value is True)
                self.invoke_proc(proc, pos, list(stack), speculative=speculative)
            return True

        if name == b"ifelse":
            p_else = self.spop(stack)
            p_then = self.spop(stack)
            condition = self.spop(stack)
            if condition.kind == "bool":
                chosen = p_then if condition.value is True else p_else
                if chosen.kind == "proc":
                    self.invoke_proc(chosen, pos, list(stack), speculative=False)
            else:
                for p in (p_then, p_else):
                    if p.kind == "proc":
                        self.invoke_proc(p, pos, list(stack), speculative=True)
            return True

        if name == b"repeat":
            proc = self.spop(stack)
            self.spop(stack)
            if proc.kind == "proc":
                self.invoke_proc(proc, pos, list(stack), speculative=True)
            return True

        if name == b"forall":
            proc = self.spop(stack)
            aggregate = self.spop(stack)
            if proc.kind == "proc":
                if aggregate.kind == "array" and aggregate.items is not None:
                    for item in aggregate.items:
                        self.invoke_proc(
                            proc, pos, list(stack) + [item.clone()], speculative=True
                        )
                elif aggregate.kind == "dict" and aggregate.entries:
                    for key, value in aggregate.entries.items():
                        self.invoke_proc(
                            proc,
                            pos,
                            list(stack) + [Sym.name(key, False), value.clone()],
                            speculative=True,
                        )
                else:
                    self.invoke_proc(proc, pos, list(stack), speculative=True)
            return True

        if name == b"loop":
            proc = self.spop(stack)
            if proc.kind == "proc":
                self.invoke_proc(proc, pos, list(stack), speculative=True)
            return True

        if name == b"stopped":
            proc = self.spop(stack)
            if proc.kind == "proc":
                self.invoke_proc(proc, pos, list(stack), speculative=True)
            stack.append(Sym.boolean(False))
            return True

        if name == b"bind":
            proc = self.spop(stack)
            stack.append(proc)
            return True

        return False

    def call_exec(self, sym: Sym, pos: int, end: int, stack: List[Sym]) -> None:
        if sym.kind in ("filter", "file") and sym.payload is not None:
            self.execute_string(sym, pos, end)
            if sym.kind == "filter" and sym.payload.kind == "ref":
                if sym.payload.encoding == "ascii85":
                    self.pending_jump = sym.payload.end + 2
                elif sym.payload.encoding == "hex":
                    self.pending_jump = sym.payload.end + 1
            return
        if sym.kind == "string" and sym.executable:
            self.execute_string(sym, pos, end)
            return
        if sym.kind == "proc":
            self.invoke_proc(sym, pos, stack)
            return
        if sym.kind in ("name", "operator") and sym.executable:
            self.call_value(sym, pos, end, stack)
            return
        if sym.danger is not None:
            self.call_value(sym, pos, end, stack)
            return
        # exec on a literal value leaves it on the stack.
        stack.append(sym)

    def invoke_proc(
        self,
        sym: Sym,
        pos: int,
        stack: List[Sym],
        *,
        speculative: bool = False,
    ) -> None:
        rng = sym.proc_range
        if not rng:
            return
        start, body_end = rng
        length = max(0, body_end - start)
        if length > self.options.inline_proc_bytes:
            return
        key = (int(start), int(body_end))
        if key in self.ctx.active_procs:
            return
        self.ctx.active_procs.add(key)
        parent_env = self.env
        if speculative:
            self.env = parent_env.fork_transaction()
        try:
            self.analyze(start, body_end, stack, stop_on_rbrace=False)
        finally:
            if speculative:
                self.env = parent_env
            self.ctx.active_procs.discard(key)

    def execute_string(self, sym: Sym, pos: int, end: int) -> None:
        encoding = "raw"
        if sym.payload is not None:
            encoding = sym.payload.encoding

        try:
            data = full_decode(sym, self.options.max_nested_bytes)
        except PayloadTooLarge:
            self.add_rule(
                ENCODED_LIMIT_RULE,
                pos,
                end,
                encoding=encoding,
                detail_reason=(
                    "可执行编码字符串解码后超过 "
                    f"{self.options.max_nested_bytes} 字节上限；无法完整验证，因此拦截。"
                ),
            )
            return
        except Exception as exc:
            self.add_rule(
                ENCODED_LIMIT_RULE,
                pos,
                end,
                encoding=encoding,
                detail_reason=f"可执行编码字符串无法安全解码: {exc}",
            )
            return

        if not data.strip():
            return

        self.add_rule(
            ENCODED_EXEC_RULE,
            pos,
            end,
            action="note",
            encoding=encoding,
            detail_reason=(
                f"已从 {encoding} 编码解码 {len(data)} 字节，并作为 PostScript 递归分析。"
            ),
        )

        if self.depth + 1 > self.options.max_depth:
            self.add_rule(
                ENCODED_LIMIT_RULE,
                pos,
                end,
                encoding=encoding,
                detail_reason=f"超过最大递归解码深度 {self.options.max_depth} 层。",
            )
            return

        digest = hashlib.sha256(data).hexdigest()
        if digest in self.ctx.decoded_hashes:
            return
        self.ctx.decoded_hashes.add(digest)
        self.report.decoded_payloads += 1

        child = PsAnalyzer(
            data,
            self.ctx,
            env=self.env,
            depth=self.depth + 1,
            source="postscript:nested",
        )
        child.analyze(0, len(data))
