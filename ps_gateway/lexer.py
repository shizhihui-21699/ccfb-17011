"""PostScript 词法分析器。

只做词法层面的工作，不理解语义：

* 识别名称、字面名称、数字、布尔、字符串、过程 ``{...}``、数组 ``[...]``、
  字典 ``<< ... >>`` 等 token；
* 在词法层直接解码 ``<hex>`` 十六进制串与 ``<~ ASCII85 ~>`` 串，使后续符号
  执行面对的是明文（对抗编码隐藏）；
* 识别并掩码 ``eexec`` 加密段（Type1 字体的标准结构，正常作业里也会出现），
  保留换行以维持偏移量/行号；
* 遇到字体二进制数据（Type42 sfnts 等）时跳过到下一段可识别的 PostScript
  文本，避免把二进制误判成代码。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from .values import VString

# PostScript 空白字符（PLRM 3.2）
WHITESPACE = frozenset({0, 9, 10, 12, 13, 32})
# 分隔符
DELIMITERS = frozenset(ord(c) for c in "()<>[]{}/%")
# 关键字
KEYWORDS = {"true": (True, "bool"), "false": (False, "bool"), "null": (None, "null")}

# 热路径常用字节（避免在 next_token 里反复调用 ord）
_B_LPAREN, _B_RPAREN = ord("("), ord(")")
_B_LT, _B_GT = ord("<"), ord(">")
_B_LBRACE, _B_RBRACE = ord("{"), ord("}")
_B_LBRACKET, _B_RBRACKET = ord("["), ord("]")
_B_SLASH, _B_PERCENT = ord("/"), ord("%")
_B_BACKSLASH, _B_NL, _B_CR = ord("\\"), ord("\n"), ord("\r")
_B_TILDE, _B_z = ord("~"), ord("z")
_B_EXCL, _B_u = ord("!"), ord("u")


@dataclass
class Token:
    """一个词法 token。

    kind 取值：``name``（可执行名称）、``litname``（``/foo`` 字面名称）、
    ``string``、``number``、``bool``、``null``、``proc``（value 为 token 列表）、
    ``mark``（``[``）、``array_end``（``]``）、``dict_start``（``<<``）、
    ``dict_end``（``>>``）。
    """

    kind: str
    value: Any
    offset: int
    line: int


# ---------------------------------------------------------------------------
# 编码解码（同时供单元测试与过滤器模拟使用）
# ---------------------------------------------------------------------------


def decode_hex_string(raw: bytes) -> bytes:
    """解码 ``<48656c6c6f>`` 形式的十六进制串。

    忽略空白；奇数个 nibble 时按 PostScript 规范在末尾补 0；
    非法十六进制字符按 0 处理（容错优先，宁可解出内容也不漏检）。
    """
    nibbles = []
    for b in raw:
        if b in WHITESPACE:
            continue
        c = chr(b)
        if "0" <= c <= "9":
            nibbles.append(b - ord("0"))
        elif "a" <= c <= "f":
            nibbles.append(b - ord("a") + 10)
        elif "A" <= c <= "F":
            nibbles.append(b - ord("A") + 10)
        else:
            nibbles.append(0)
    if len(nibbles) % 2:
        nibbles.append(0)
    out = bytearray()
    for i in range(0, len(nibbles), 2):
        out.append((nibbles[i] << 4) | nibbles[i + 1])
    return bytes(out)


def decode_ascii85(raw: bytes) -> bytes:
    """解码 ``<~ ... ~>`` 形式的 ASCII85 串（Adobe 标准编码）。"""
    out = bytearray()
    group: list[int] = []

    def flush(full: bool) -> None:
        if not group:
            return
        if full:
            value = 0
            for d in group:
                value = value * 85 + d
            out.extend(value.to_bytes(4, "big"))
        elif len(group) == 1:
            # 规范规定只剩 1 个字符是编码错误，忽略
            pass
        else:
            # 尾组按 84 补齐后解码；k 个编码字符还原 k-1 个字节
            padded = group + [84] * (5 - len(group))
            value = 0
            for d in padded:
                value = value * 85 + d
            out.extend(value.to_bytes(4, "big")[: len(group) - 1])

    for b in raw:
        if b in WHITESPACE:
            continue
        if b == ord("z") and not group:
            out.extend(b"\x00\x00\x00\x00")
            continue
        if b == ord("~"):  # 结束标记 ~>
            break
        if ord("!") <= b <= ord("u"):  # 33..117
            group.append(b - ord("!"))
            if len(group) == 5:
                flush(full=True)
                group = []
        # 其它字符按规范属于编码错误，这里容错跳过
    flush(full=False)
    return bytes(out)

def _decode_ps_literal(raw: bytes) -> bytes:
    """解码 ``(...)`` 字面字符串里的转义序列。"""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b != ord("\\"):
            out.append(b)
            i += 1
            continue
        i += 1
        if i >= n:
            break
        c = raw[i]
        simple = {
            ord("n"): ord("\n"),
            ord("r"): ord("\r"),
            ord("t"): ord("\t"),
            ord("b"): ord("\b"),
            ord("f"): ord("\f"),
            ord("("): ord("("),
            ord(")"): ord(")"),
            ord("\\"): ord("\\"),
            ord("\n"): None,  # 行连接：删除换行
            ord("\r"): None,
        }
        if c in simple:
            replacement = simple[c]
            if replacement is not None:
                out.append(replacement)
            else:
                # \r\n 行连接
                if c == ord("\r") and i + 1 < n and raw[i + 1] == ord("\n"):
                    i += 1
            i += 1
            continue
        if ord("0") <= c <= ord("7"):  # 1~3 位八进制
            digits = []
            for _ in range(3):
                if i < n and ord("0") <= raw[i] <= ord("7"):
                    digits.append(raw[i] - ord("0"))
                    i += 1
                else:
                    break
            value = 0
            for d in digits:
                value = (value << 3) | d
            out.append(value & 0xFF)
            continue
        # 其它 \x 退化为 x 本身
        out.append(c)
        i += 1
    return bytes(out)


# ---------------------------------------------------------------------------
# eexec 加密段掩码
# ---------------------------------------------------------------------------


#: 预计算的单词字节查找表（避免热路径上的集合成员判断与函数调用）
WORD_BYTES = bytes(
    1 if (b >= 128 or (b not in WHITESPACE and b not in DELIMITERS)) else 0
    for b in range(256)
)

#: 空白字节查找表
_WS_LOOKUP = bytes(1 if b in WHITESPACE else 0 for b in range(256))


def _is_word_byte(b: int) -> bool:
    return WORD_BYTES[b] == 1


def mask_eexec(data: bytes) -> tuple[bytes, list[tuple[int, int]]]:
    """把 eexec 加密体替换为空格（保留换行），返回掩码后数据与区域列表。

    Type1 字体程序的固定结构是::

        currentfile eexec\n <加密字节...> \ncleartomark

    加密段对静态分析无意义且必然是二进制噪声；掩码后既不会被误判成
    可执行代码，也保留了行号与字节偏移。
    """
    regions: list[tuple[int, int]] = []
    result = bytearray(data)
    pos = 0
    n = len(data)
    needle = b"eexec"
    while True:
        idx = data.find(needle, pos)
        if idx < 0:
            break
        end = idx + len(needle)
        # 必须是独立单词
        left_ok = idx == 0 or not _is_word_byte(data[idx - 1])
        right_ok = end >= n or not _is_word_byte(data[end])
        if left_ok and right_ok:
            # 找加密体起点（跳过空白）
            body_start = end
            while body_start < n and data[body_start] in WHITESPACE:
                body_start += 1
            clear = data.find(b"cleartomark", body_start)
            body_end = clear if clear >= 0 else n
            for j in range(body_start, body_end):
                if result[j] != ord("\n"):
                    result[j] = ord(" ")
            regions.append((body_start, body_end))
            pos = body_end
        else:
            pos = end
    return bytes(result), regions


# ---------------------------------------------------------------------------
# 词法分析主类
# ---------------------------------------------------------------------------


class Lexer:
    def __init__(self, data: bytes, max_binary_skip: int = 8 * 1024 * 1024):
        self.data = data
        self.n = len(data)
        self.pos = 0
        self.line = 1
        self.binary_skipped = 0
        self.binary_regions: list[tuple[int, int]] = []
        self.max_binary_skip = max_binary_skip

    # -- 基础工具 -----------------------------------------------------------

    def _skip_ws_comments(self) -> None:
        data = self.data
        n = self.n
        ws_table = _WS_LOOKUP
        while self.pos < n:
            b = data[self.pos]
            if b == _B_NL:
                self.line += 1
                self.pos += 1
            elif ws_table[b]:
                self.pos += 1
            elif b == _B_PERCENT:
                # 注释到行尾
                pos = self.pos
                while pos < n and data[pos] != _B_NL and data[pos] != _B_CR:
                    pos += 1
                self.pos = pos
            else:
                break

    def _resync_binary(self) -> None:
        """跳过非 PostScript 二进制数据，直到下一段可识别文本。

        判定重新同步的条件：遇到换行后，接下来的可打印 ASCII 字节看起来像
        token 起点或 ``%`` 注释（典型如 ``%%EndBinary``、``cleartomark``）。
        """
        start = self.pos
        data = self.data
        n = self.n
        skipped = 0
        while self.pos < n and skipped < self.max_binary_skip:
            b = data[self.pos]
            if b == ord("\n"):
                self.line += 1
                self.pos += 1
                probe = self.pos
                while probe < n and data[probe] in WHITESPACE and data[probe] != ord("\n"):
                    probe += 1
                if probe < n:
                    c = data[probe]
                    if c < 127 and (
                        c == ord("%")
                        or _is_word_byte(c)
                        or c in (ord("/"), ord("("), ord("<"), ord("{"), ord("["))
                    ):
                        break
            else:
                self.pos += 1
            skipped += 1
        self.binary_skipped += self.pos - start
        if self.pos > start:
            self.binary_regions.append((start, self.pos))

    # -- 各 token 类型 ------------------------------------------------------

    def _read_literal_string(self) -> VString:
        data = self.data
        n = self.n
        start_line = self.line
        start_offset = self.pos
        self.pos += 1  # 吃掉 (
        depth = 1
        begin = self.pos
        while self.pos < n:
            b = data[self.pos]
            if b == ord("\\"):
                if data[self.pos + 1 : self.pos + 2] == b"\n":
                    self.line += 1
                self.pos += 2
                continue
            if b == ord("("):
                depth += 1
            elif b == ord(")"):
                depth -= 1
                if depth == 0:
                    raw = data[begin : self.pos]
                    self.pos += 1
                    return VString(
                        content=_decode_ps_literal(raw),
                        offset=start_offset,
                    ).mark(start_offset)
            elif b == ord("\n"):
                self.line += 1
            self.pos += 1
        # 未闭合：取到 EOF
        raw = data[begin : self.pos]
        return VString(content=_decode_ps_literal(raw), offset=start_offset).mark(start_offset)

    def _read_hex_or_a85(self) -> Token:
        data = self.data
        n = self.n
        start_offset = self.pos
        if data[self.pos : self.pos + 2] == b"<~":
            # ASCII85
            self.pos += 2
            begin = self.pos
            while self.pos < n and data[self.pos : self.pos + 2] != b"~>":
                if data[self.pos] == ord("\n"):
                    self.line += 1
                self.pos += 1
            raw = data[begin : self.pos]
            if self.pos < n:
                self.pos += 2  # 吃掉 ~>
            return Token(
                "string",
                VString(
                    content=decode_ascii85(raw),
                    synthesized=True,
                    origin="ascii85",
                    offset=start_offset,
                ),
                start_offset,
                self.line,
            )
        # 十六进制串 <...>（<< 是字典开始，由这里先行排除）
        if data[self.pos : self.pos + 2] == b"<<":
            self.pos += 2
            return Token("dict_start", "<<", start_offset, line)
        self.pos += 1  # 吃掉 <
        begin = self.pos
        while self.pos < n and data[self.pos] != ord(">"):
            if data[self.pos] == ord("\n"):
                self.line += 1
            self.pos += 1
        raw = data[begin : self.pos]
        if self.pos < n:
            self.pos += 1
        return Token(
            "string",
            VString(
                content=decode_hex_string(raw),
                synthesized=True,
                origin="hex",
                offset=start_offset,
            ),
            start_offset,
            self.line,
        )

    def _read_word(self) -> Token:
        data = self.data
        n = self.n
        start = self.pos
        start_line = self.line
        word_table = WORD_BYTES
        pos = self.pos
        while pos < n and word_table[data[pos]]:
            pos += 1
        self.pos = pos
        word = data[start:pos]
        # 尽量按 ASCII 解释名称；含高位字节说明流里混入了二进制噪声
        try:
            text = word.decode("ascii")
        except UnicodeDecodeError:
            self.pos = start
            self._resync_binary()
            return self.next_token()
        if text in KEYWORDS:
            value, kind = KEYWORDS[text]
            if kind == "bool":
                return Token("bool", value, start, start_line)
            return Token("null", None, start, start_line)
        if _looks_numeric(text):
            return Token("number", _parse_number(text), start, start_line)
        return Token("name", text, start, start_line)

    def _read_proc(self) -> Token:
        start = self.pos
        line = self.line
        self.pos += 1  # {
        body: list[Token] = []
        while True:
            self._skip_ws_comments()
            if self.pos >= self.n:
                break
            if self.data[self.pos] == ord("}"):
                self.pos += 1
                break
            tok = self.next_token()
            if tok is not None:
                body.append(tok)
        return Token("proc", body, start, line)

    # -- 主入口 -------------------------------------------------------------

    def next_token(self) -> Optional[Token]:
        self._skip_ws_comments()
        if self.pos >= self.n:
            return None
        data = self.data
        b = data[self.pos]
        line = self.line
        offset = self.pos

        if b == _B_LPAREN:
            return Token("string", self._read_literal_string(), offset, line)
        if b == _B_LT:
            if data[self.pos : self.pos + 2] == b"<<":
                self.pos += 2
                return Token("dict_start", "<<", offset, line)
            return self._read_hex_or_a85()
        if b == _B_GT:
            if data[self.pos : self.pos + 2] == b">>":
                self.pos += 2
                return Token("dict_end", ">>", offset, line)
            # 孤立 > 属于语法错误，跳过以免死循环
            self.pos += 1
            return self.next_token()
        if b == _B_LBRACE:
            return self._read_proc()
        if b == _B_RBRACE:  # 多余的 }
            self.pos += 1
            return self.next_token()
        if b == _B_LBRACKET:
            self.pos += 1
            return Token("mark", "[", offset, line)
        if b == _B_RBRACKET:
            self.pos += 1
            return Token("array_end", "]", offset, line)
        if b == _B_SLASH:
            # //name 为立即求值名称，按字面名称处理（引擎在 def 场景外不展开）
            self.pos += 1
            if self.pos < self.n and data[self.pos] == _B_SLASH:
                self.pos += 1
            ws = self.pos
            word_table = WORD_BYTES
            while self.pos < self.n and word_table[data[self.pos]]:
                self.pos += 1
            if self.pos == ws:  # 孤立 /
                return self.next_token()
            return Token("litname", data[ws : self.pos].decode("latin-1"), offset, line)
        if b < 128 and WORD_BYTES[b]:
            return self._read_word()
        # 不可识别字节：按二进制段处理并尝试重新同步
        self._resync_binary()
        return self.next_token()

    def tokenize(self) -> list[Token]:
        tokens: list[Token] = []
        while True:
            tok = self.next_token()
            if tok is None:
                break
            tokens.append(tok)
        return tokens


def _looks_numeric(text: str) -> bool:
    t = text
    if t.startswith(("+", "-")):
        t = t[1:]
    if not t:
        return False
    if "#" in t:  # radix#value，如 16#FF
        base, _, value = t.partition("#")
        return base.isdigit() and value != "" and all(c in "0123456789ABCDEFabcdef.+-" for c in value)
    if t in ("", ".", "-", "+"):
        return False
    # 快速路径：纯整数（CAD 坐标里占绝大多数）与简单小数
    if t.isdigit():
        return True
    if t.replace(".", "", 1).isdigit() and "." in t:
        return True
    dot = exp = digit = False
    for i, c in enumerate(t):
        if c.isdigit():
            digit = True
        elif c == ".":
            if dot or exp:
                return False
            dot = True
        elif c in "eE":
            if exp or not digit:
                return False
            exp = True
        elif c in "+-" and i > 0 and t[i - 1] not in "eE":
            return False
        else:
            return False
    return digit


def _parse_number(text: str) -> float:
    try:
        if "#" in text:
            base, _, value = text.partition("#")
            sign = 1
            if value[:1] in ("+", "-"):
                sign = -1 if value[0] == "-" else 1
                value = value[1:]
            return float(sign * int(value, int(base)))
        return float(text)
    except ValueError:
        return 0.0


def tokenize_postscript(
    data: bytes,
) -> tuple[list[Token], dict[str, Any]]:
    """便捷入口：先掩码 eexec，再词法分析。

    返回 token 列表与统计信息（eexec 区域、跳过的二进制字节数等）。
    """
    masked, eexec_regions = mask_eexec(data)
    lexer = Lexer(masked)
    tokens = lexer.tokenize()
    stats = {
        "eexec_regions": eexec_regions,
        "binary_skipped": lexer.binary_skipped,
        "binary_regions": lexer.binary_regions,
        "token_count": len(tokens),
        "masked_size": len(masked),
    }
    return tokens, stats
