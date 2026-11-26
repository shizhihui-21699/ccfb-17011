"""Symbolic operand-stack values and dictionary/alias environment."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Dict, List, Optional

from .model import Rule


@dataclass
class Payload:
    """A lazily decodable string value.

    Most large strings in CAD/font jobs are never converted to names or
    executed, so retaining a range into the mmap avoids decoding them eagerly.
    """

    kind: str = "bytes"  # bytes | ref | composite
    data: Optional[bytes] = None
    buf: Any = None
    start: int = 0
    end: int = 0
    encoding: str = "raw"  # raw | literal | hex | ascii85
    parts: Optional[List["Payload"]] = None

    @staticmethod
    def of_bytes(data: bytes) -> "Payload":
        return Payload(kind="bytes", data=data)

    @staticmethod
    def ref(buf: Any, start: int, end: int, encoding: str) -> "Payload":
        return Payload(kind="ref", buf=buf, start=start, end=end, encoding=encoding)

    @staticmethod
    def composite(parts: List["Payload"]) -> "Payload":
        return Payload(kind="composite", parts=parts)


@dataclass
class Sym:
    kind: str = "unknown"
    value: Any = None
    executable: bool = False
    danger: Optional[Rule] = None
    payload: Optional[Payload] = None
    truncated: bool = False
    size: Optional[int] = None
    items: Optional[List["Sym"]] = None
    entries: Optional[Dict[bytes, "Sym"]] = None
    proc_range: Optional[tuple] = None
    defined_at: Optional[int] = None
    label: bytes = b""

    @staticmethod
    def unknown() -> "Sym":
        return Sym(kind="unknown")

    @staticmethod
    def integer(n: int) -> "Sym":
        return Sym(kind="int", value=n)

    @staticmethod
    def boolean(v: bool) -> "Sym":
        return Sym(kind="bool", value=v)

    @staticmethod
    def name(value: bytes, executable: bool = False) -> "Sym":
        return Sym(kind="name", value=value, executable=executable, label=value)

    @staticmethod
    def operator(value: bytes, danger: Optional[Rule] = None) -> "Sym":
        return Sym(
            kind="operator",
            value=value,
            executable=True,
            danger=danger,
            label=value,
        )

    @staticmethod
    def dangerous(value: bytes, rule: Rule) -> "Sym":
        return Sym.operator(value, rule)

    @staticmethod
    def string(
        value: bytes,
        *,
        payload: Optional[Payload] = None,
        truncated: bool = False,
        size: Optional[int] = None,
        mutable: bool = False,
    ) -> "Sym":
        kind = "string"
        sym = Sym(
            kind=kind,
            value=bytearray(value) if mutable else value,
            payload=payload,
            truncated=truncated,
            size=size if size is not None else (len(value) if not truncated else size),
        )
        return sym

    @staticmethod
    def mutable_string(size: int, tracked: int = 256) -> "Sym":
        n = max(0, min(size, tracked))
        return Sym(
            kind="string",
            value=bytearray(n),
            size=size,
            truncated=size > n,
        )

    @staticmethod
    def proc(start: int, end: int) -> "Sym":
        return Sym(kind="proc", executable=True, proc_range=(start, end))

    @staticmethod
    def mark(mark_type: str = "stack") -> "Sym":
        return Sym(kind="mark", value=mark_type)

    @staticmethod
    def dictionary(name: bytes = b"") -> "Sym":
        return Sym(kind="dict", entries={}, label=name)

    def clone(self) -> "Sym":
        # Dataclass shallow copy is sufficient: payloads/rules are immutable and
        # mutable string bytearrays intentionally have reference semantics in
        # PostScript; dup duplicates the reference, not the container.
        return replace(self)

    def with_executable(self, executable: bool = True) -> "Sym":
        return replace(self, executable=executable)

    def text(self, limit: int = 4096) -> Optional[bytes]:
        """Best-effort short textual value for names/evidence."""
        if self.kind in ("name", "operator") and isinstance(self.value, bytes):
            return self.value[:limit]
        if self.kind == "string":
            v = self.value
            if isinstance(v, bytearray):
                return bytes(v[:limit])
            if isinstance(v, bytes):
                return v[:limit]
        if self.kind in ("int", "bool"):
            return str(self.value).encode("ascii", "replace")
        return None


class Env:
    """A small dictionary stack.

    PostScript name lookup is dynamic, so aliases collected from def/put/store
    are retained.  Nested procedure scans share the global environment as a
    conservative over-approximation.
    """

    def __init__(
        self,
        scopes: Optional[List[Dict[bytes, Sym]]] = None,
        copy_on_push: bool = False,
    ) -> None:
        self.scopes: List[Dict[bytes, Sym]] = scopes if scopes is not None else [{}]
        # Transactional forks copy symbolic dictionary mappings when ``begin``
        # enters them, so speculative dead/branch code cannot poison the parent.
        self.copy_on_push = copy_on_push

    def define(self, name: bytes, sym: Sym) -> None:
        if not name:
            return
        self.scopes[-1][name] = sym

    def define_global(self, name: bytes, sym: Sym) -> None:
        if not name:
            return
        self.scopes[0][name] = sym

    def lookup(self, name: bytes) -> Optional[Sym]:
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return None

    def push(self, entries: Optional[Dict[bytes, Sym]] = None) -> None:
        # If entries belong to a symbolic PostScript dictionary, use that same
        # mapping so definitions survive end ... later begin.
        self.scopes.append(entries if entries is not None else {})

    def push_dictionary(self, entries: Optional[Dict[bytes, Sym]]) -> None:
        if entries is None:
            self.push(None)
        elif self.copy_on_push:
            self.push(dict(entries))
        else:
            self.push(entries)

    def fork_transaction(self) -> "Env":
        return Env([dict(scope) for scope in self.scopes], copy_on_push=True)

    def pop(self) -> Dict[bytes, Sym]:
        if len(self.scopes) == 1:
            return {}
        return self.scopes.pop()
