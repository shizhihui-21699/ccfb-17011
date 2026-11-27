"""PostScript 轻量符号执行引擎。

设计目标不是完整实现 PostScript 解释器，而是回答一个安全问题：
**作业最终是否会触达打印机文件系统的访问操作符，且文件名是什么。**

为此追踪：

1. 操作数栈上的抽象值（见 :mod:`ps_gateway.values`）；
2. 字典栈与用户 ``def`` 建立的名称别名——``/f /file def f`` 与直接写
   ``file`` 等价，别名链会被完整记录；
3. ``cvx``/``exec`` 产生的动态执行：字符串被标记为可执行后，执行时对其
   内容重新词法分析并在当前字典环境下解释，因此十六进制/ASCII85 解码后
   藏起来的 ``file`` 一样会被追到；
4. 文件句柄污染：``file`` 打开的句柄在 ``readline``/``readstring``/
   ``filter`` 等任何后续使用处都会再次命中；``currentfile`` 与字体过滤器
   产生的句柄视为干净，保证正常字体作业放行。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .lexer import Lexer, Token
from .values import (
    VArray,
    VBool,
    VDict,
    VFileHandle,
    VFilter,
    VMark,
    VName,
    VNull,
    VNumber,
    VOp,
    VProc,
    VString,
    VUnknown,
    VValue,
)


# ---------------------------------------------------------------------------
# 策略与发现
# ---------------------------------------------------------------------------


@dataclass
class Policy:
    """扫描策略。"""

    #: 无法静态消解的动态执行（二进制串 exec 等）是否按拦截处理。
    block_dynamic_unresolved: bool = True
    #: startjob/exitserver 等服务器控制操作是否拦截。
    block_server_control: bool = True
    #: 超过执行步数上限时是否 fail-closed 拦截。
    fail_closed_on_limit: bool = True
    #: 单作业最大符号执行步数（每个 token / 操作符各算一步）。
    max_steps: int = 5_000_000
    #: 单个循环结构最大展开迭代次数。
    max_loop_iterations: int = 2_000
    #: 嵌套执行（exec/过程调用）最大深度。
    max_call_depth: int = 200


@dataclass
class Finding:
    severity: str  # block / suspicious / info
    rule: str
    message: str
    offset: int = -1
    line: int = -1
    detail: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# 操作符分类
# ---------------------------------------------------------------------------

#: 直接访问设备存储/文件系统的操作符
FS_OPERATORS = frozenset(
    {
        "file",
        "deletefile",
        "renamefile",
        "filenameforall",  # 文件枚举
        "status",
        "setfileposition",
        "fileposition",
        "run",  # 从文件系统读取并执行
    }
)

#: 服务器/作业控制（可用于持久化或脱离作业沙箱）
SERVER_CONTROL_OPS = frozenset({"startjob", "exitserver", "serverdict"})

#: 受污染句柄上的读写操作
HANDLE_READ_OPS = frozenset(
    {
        "read",
        "readchar",
        "readline",
        "readstring",
        "readhexstring",
        "readequal",
        "readinto",
        "bytesavailable",
        "token",  # 仅当作用于句柄时
    }
)
HANDLE_WRITE_OPS = frozenset(
    {
        "write",
        "writehexstring",
        "writestring",
        "writeobject",
        "print",
        "=",
        "==",
        "flush",
        "flushfile",
        "closefile",
        "setfileposition",
    }
)

#: 可对字符串做即时解码的过滤器（攻击样本常用它把载荷还原后再 cvx exec）
DECODING_FILTERS = frozenset({"ASCII85Decode", "ASCIIHexDecode", "FlateDecode"})


#: 常见标准操作符的 (输入数, 输出数)，用于未显式建模的操作符维持栈平衡。
OP_ARITY: dict[str, tuple[int, int]] = {
    # 数学/比较
    "add": (2, 1), "sub": (2, 1), "mul": (2, 1), "div": (2, 1), "idiv": (2, 1),
    "mod": (2, 1), "neg": (1, 1), "abs": (1, 1), "ceiling": (1, 1), "floor": (1, 1),
    "round": (1, 1), "truncate": (1, 1), "sqrt": (1, 1), "atan": (2, 1),
    "cos": (1, 1), "sin": (1, 1), "exp": (2, 1), "ln": (1, 1), "log": (1, 1),
    "cvi": (1, 1), "cvr": (1, 1), "cvn": (1, 1), "type": (1, 1), "xcheck": (1, 1),
    "rcheck": (1, 1), "wcheck": (1, 1), "executeonly": (1, 1), "noaccess": (1, 1),
    "readonly": (1, 1), "false": (0, 1), "true": (0, 1), "null": (0, 1),
    "eq": (2, 1), "ne": (2, 1), "gt": (2, 1), "ge": (2, 1), "lt": (2, 1),
    "le": (2, 1), "and": (2, 1), "or": (2, 1), "xor": (2, 1), "not": (1, 1),
    "bitshift": (2, 1), "isinteger": (1, 1), "isreal": (1, 1), "isboolean": (1, 1),
    "isstring": (1, 1), "isarray": (1, 1), "isdict": (1, 1), "isfile": (1, 1),
    "isnumber": (1, 1), "clamp": (2, 1), "sum": (1, 1),
    # 字符串
    "string": (1, 1), "length": (1, 1), "anchorsearch": (2, 3), "search": (3, 4),
    "cvrs": (3, 1), "print": (1, 0), "=": (1, 0), "==": (1, 0),
    "chars": (1, 1), "ustring": (1, 1),
    # 字典/数组
    "maxlength": (1, 1), "dict": (1, 1), "where": (1, 2), "known": (2, 1),
    "load": (1, 1), "array": (1, 1), "packedarray": (0, 1), "alength": (1, 1),
    "astore": (1, 1), "aload": (1, 2), "currentdict": (0, 1),
    "countdictstack": (0, 1), "dictstack": (1, 1), "userdict": (0, 1),
    "systemdict": (0, 1), "globaldict": (0, 1), "statusdict": (0, 1),
    "errordict": (0, 1), "FontDirectory": (0, 1), "currentpagedevice": (0, 1),
    "pagedevice": (0, 1), "findfont": (1, 1), "findresource": (2, 1),
    "defineresource": (3, 1), "undefineresource": (2, 0), "resourceforall": (5, 0),
    "definefont": (2, 1), "undefinefont": (1, 0), "scalefont": (2, 1),
    "makefont": (2, 1), "selectfont": (2, 0), "setfont": (1, 0), "currentfont": (0, 1),
    "FontMatrix": (1, 1), "cachestatus": (0, 4),
    # 图形状态（CAD 作业的主体，全部按无副作用建模）
    "moveto": (2, 0), "lineto": (2, 0), "curveto": (6, 0), "rmoveto": (2, 0),
    "rlineto": (2, 0), "rcurveto": (6, 0), "arc": (5, 0), "arcn": (5, 0),
    "arct": (5, 1), "arcto": (5, 2), "charpath": (3, 0), "clip": (0, 0),
    "clippath": (0, 0), "eoclip": (0, 0), "closepath": (0, 0), "newpath": (0, 0),
    "stroke": (0, 0), "fill": (0, 0), "eofill": (0, 0), "ustroke": (0, 0),
    "ufill": (1, 0), "ueofill": (1, 0), "show": (1, 0), "ashow": (4, 0),
    "awidthshow": (6, 0), "widthshow": (5, 0), "xshow": (2, 0), "yshow": (2, 0),
    "xyshow": (3, 0), "kshow": (2, 0), "glyphshow": (1, 0), "showpage": (0, 0),
    "copypage": (0, 0), "erasepage": (0, 0), "setlinewidth": (1, 0),
    "setlinecap": (1, 0), "setlinejoin": (1, 0), "setmiterlimit": (1, 0),
    "setdash": (2, 0), "setgray": (1, 0), "sethsbcolor": (3, 0),
    "setrgbcolor": (3, 0), "setcmykcolor": (4, 0), "setcolor": (1, 0),
    "setcolorspace": (1, 0), "currentgray": (0, 1), "currentrgbcolor": (0, 3),
    "setflat": (1, 0), "setoverprint": (1, 0), "setgstate": (1, 0),
    "currentgstate": (1, 1), "gsave": (0, 1), "grestore": (0, 0),
    "grestoreall": (0, 0), "initgraphics": (0, 0),
    "concatmatrix": (7, 1), "matrix": (0, 1), "identmatrix": (1, 1),
    "initmatrix": (0, 0), "defaultmatrix": (1, 1), "setmatrix": (1, 0),
    "currentmatrix": (1, 1), "translate": (2, 0), "rotate": (1, 0), "scale": (2, 0),
    "transform": (3, 2), "itransform": (3, 2), "dtransform": (3, 2),
    "idtransform": (3, 2), "invertmatrix": (2, 1), "pathbbox": (0, 4),
    "pathforall": (4, 0), "flattenpath": (0, 0), "reversepath": (0, 0),
    "strokepath": (0, 0), "upath": (1, 1), "uappend": (2, 0), "inufill": (2, 1),
    "ineofill": (2, 1), "infill": (2, 1), "instroke": (3, 1), "inustroke": (3, 1),
    "rectstroke": (0, 0), "rectfill": (0, 0), "rectclip": (0, 0),
    "setstrokeadjust": (1, 0), "setcolorrendering": (1, 0),
    "setcolortransfer": (4, 0), "setblackgeneration": (1, 0),
    "setundercolorremoval": (1, 0), "sethalftone": (1, 0), "setscreen": (3, 0),
    "settransfer": (1, 0), "currenttransfer": (0, 1), "setvmthreshold": (1, 0),
    "setcachedevice": (0, 0), "setcachelimit": (1, 0), "setcacheparams": (2, 0),
    "setpagedevice": (1, 0), "setdevparams": (2, 0), "getdevparams": (1, 1),
    "currentsystemparams": (1, 1), "setsystemparams": (1, 0),
    "currentuserparams": (1, 1), "setuserparams": (1, 0), "setjobname": (1, 0),
    "currentsmoothness": (0, 1), "setsmoothness": (1, 0), "setblendmode": (1, 0),
    # 栈/杂项
    "count": (0, 1), "pstack": (0, 0), "stack": (0, 0), "pprint": (0, 0),
    "quit": (0, 0), "stop": (0, 0), "nulldevice": (0, 0), "vmstatus": (0, 3),
    "languagelevel": (0, 1), "product": (0, 1),
    "revision": (0, 1), "version": (0, 1), "serialnumber": (0, 1),
    "realformat": (0, 1), "printername": (0, 1), "bytesavailable": (1, 1),
    "environment": (0, 1), "featurebegin": (1, 0), "featurebeginnoerr": (1, 0),
    "featureend": (0, 0), "bind": (1, 1), "exec": (1, 0), "cvx": (1, 1),
    "cvlit": (1, 1), "filter": (0, 1), "currentfile": (0, 1),
    "save": (0, 1), "restore": (1, 0), "mark": (0, 1), "cleartomark": (0, 0),
    "cleardictstack": (0, 0), "begin": (1, 0), "end": (0, 0), "def": (2, 0),
    "store": (2, 0), "put": (3, 0), "get": (2, 1), "getinterval": (3, 1),
    "putinterval": (3, 0), "copy": (0, 1), "dup": (1, 2), "exch": (2, 2),
    "pop": (1, 0), "roll": (0, 0), "index": (0, 1), "clear": (0, 0),
    "if": (2, 0), "ifelse": (4, 0), "for": (4, 0), "repeat": (2, 0),
    "loop": (1, 0), "forall": (2, 0), "exit": (0, 0), "stopped": (1, 1),
    "countexecstack": (0, 1), "execstack": (1, 1), "resourcestatus": (2, 3),
    "defineuserobject": (2, 0),
    "execuserobject": (1, 0), "undefineuserobject": (1, 0), "UserObjects": (0, 1),
    "split": (1, 2), "viewclip": (0, 0), "viewclippath": (0, 0),
    "setviewclip": (0, 0), "rectviewclip": (0, 0), "initviewclip": (0, 0),
}

#: bind 能识别的标准操作符集合（显式建模的 + arity 表中的 + 危险操作符）
STANDARD_OPS = frozenset(
    set(OP_ARITY)
    | FS_OPERATORS
    | SERVER_CONTROL_OPS
    | HANDLE_READ_OPS
    | HANDLE_WRITE_OPS
    | {
        "filedecode",
        "fileencode",
        "deletefile",
        "filenameforall",
        "renamefile",
        "filterdetail",
        "undef",
        "known",
        "key",
        "refount",
        "noerror",
        "handleerror",
        "ostart",
        "ostop",
        "bdelta",
        "rdelta",
    }
)


class _StopSignal(Exception):
    """对应 PostScript 的 stop。"""


class _ExitSignal(Exception):
    """对应 PostScript 的 exit（跳出最近循环）。"""


# ---------------------------------------------------------------------------
# 引擎
# ---------------------------------------------------------------------------


class SymbolicEngine:
    def __init__(self, policy: Optional[Policy] = None):
        self.policy = policy or Policy()
        self.stack: list[VValue] = []
        self.dict_stack: list[VDict] = [
            VDict(special="systemdict"),
            VDict(special="globaldict"),
            VDict(special="userdict"),
        ]
        self.findings: list[Finding] = []
        self.steps = 0
        self.loop_iterations = 0
        self.call_depth = 0
        self.cur_offset = -1
        self.cur_line = -1
        self.limit_hit = False
        self._seen_finding: set[tuple] = set()
        # 操作符 -> 已绑定 handler 的分发表（只构建一次，替代热路径 getattr）
        self._handlers: dict[str, Any] = {
            attr[4:]: getattr(self, attr)
            for attr in dir(self)
            if attr.startswith("_op_")
        }

    # -- 报告 ---------------------------------------------------------------

    def report(
        self,
        severity: str,
        rule: str,
        message: str,
        offset: Optional[int] = None,
        detail: Optional[dict[str, Any]] = None,
    ) -> None:
        off = self.cur_offset if offset is None else offset
        key = (rule, message, off)
        if key in self._seen_finding:
            return
        self._seen_finding.add(key)
        self.findings.append(
            Finding(
                severity=severity,
                rule=rule,
                message=message,
                offset=off,
                line=self.cur_line,
                detail=detail or {},
            )
        )

    # -- 栈与字典辅助 -------------------------------------------------------

    def pop(self) -> VValue:
        if not self.stack:
            return VUnknown()
        return self.stack.pop()

    def pop_marked(self) -> list[VValue]:
        """弹出到最近的 mark，返回 mark 之上的值（保持顺序）。"""
        items: list[VValue] = []
        while self.stack and not isinstance(self.stack[-1], VMark):
            items.append(self.stack.pop())
        if self.stack:
            self.stack.pop()  # mark
        items.reverse()
        return items

    def lookup(self, name: str) -> VValue:
        """按字典栈从顶到底解析名称。

        系统字典（systemdict/userdict 等）中未显式赋值的名称一律视为内置
        操作符——未定义名称在真实解释器里会报错，这里按内置处理可避免
        对正常作业的误报。
        """
        for d in reversed(self.dict_stack):
            if name in d.entries:
                return d.entries[name]
            if d.special:
                return VOp(builtin=name)
        return VUnknown(kind="unresolved-name")

    def define(self, name: str, value: VValue) -> None:
        """def/store：写入字典栈。def 写最顶字典，store 写第一个用户字典。"""
        self.dict_stack[-1].entries[name] = value

    # -- 主执行循环 ---------------------------------------------------------

    def run_tokens(self, tokens: list[Token]) -> None:
        for tok in tokens:
            self.steps += 1
            if self.steps > self.policy.max_steps:
                self.limit_hit = True
                self.report(
                    "block" if self.policy.fail_closed_on_limit else "info",
                    "analysis-limit",
                    f"符号执行步数超过上限 {self.policy.max_steps}，为保证安全按未完成分析处理",
                    offset=tok.offset,
                )
                return
            self.cur_offset = tok.offset
            self.cur_line = tok.line
            self._dispatch_token(tok)

    def _dispatch_token(self, tok: Token) -> None:
        kind = tok.kind
        if kind == "name":
            self._execute(VName(name=tok.value, executable=True, offset=tok.offset))
        elif kind == "litname":
            self.stack.append(VName(name=tok.value, offset=tok.offset))
        elif kind == "string":
            self.stack.append(tok.value)
        elif kind == "number":
            self.stack.append(
                VNumber(value=tok.value, is_int=float(tok.value).is_integer(), offset=tok.offset)
            )
        elif kind == "bool":
            self.stack.append(VBool(value=bool(tok.value), offset=tok.offset))
        elif kind == "null":
            self.stack.append(VNull(offset=tok.offset))
        elif kind == "mark":
            self.stack.append(VMark(offset=tok.offset))
        elif kind == "array_end":
            items = self.pop_marked()
            self.stack.append(VArray(items=items, offset=tok.offset))
        elif kind == "dict_start":
            self.stack.append(VMark(offset=tok.offset))
        elif kind == "dict_end":
            items = self.pop_marked()
            pairs: dict[str, VValue] = {}
            for i in range(0, len(items) - 1, 2):
                key, val = items[i], items[i + 1]
                if isinstance(key, VName):
                    pairs[key.name] = val
            self.stack.append(VDict(entries=pairs, offset=tok.offset))
        elif kind == "proc":
            self.stack.append(VProc(body=tok.value, offset=tok.offset))
        elif kind == "bound-op":  # bind 在词法体内替换出的已绑定操作符
            self._execute(tok.value)
        else:  # pragma: no cover - 防御性分支
            self.report("info", "lexer-unknown-token", f"未识别的 token 类型 {kind}")

    # -- 值执行 -------------------------------------------------------------

    def _execute(self, value: VValue) -> None:
        if isinstance(value, VOp):
            self._run_operator(value)
        elif isinstance(value, VName):
            if not value.executable:
                self.stack.append(value)
                return
            resolved = self.lookup(value.name)
            if isinstance(resolved, VOp):
                # 执行名称得到操作符：把名称补进别名链（去重防自引用）
                chain = tuple(n for n in resolved.alias_chain if n != value.name)
                if value.name != resolved.builtin:
                    chain = (value.name,) + chain
                resolved = VOp(
                    builtin=resolved.builtin,
                    alias_chain=chain,
                    offset=value.offset,
                )
            elif isinstance(resolved, VName) and resolved.name == value.name:
                return  # 自引用，避免死循环
            self._execute(resolved)
        elif isinstance(value, VProc):
            self._call_proc(value)
        elif isinstance(value, VArray):
            if value.executable:
                for item in value.items:
                    self._execute(item)
            else:
                self.stack.append(value)
        elif isinstance(value, VString):
            if value.executable:
                self._exec_dynamic_string(value)
            else:
                self.stack.append(value)
        elif isinstance(value, (VFileHandle, VFilter)):
            # 把文件/流对象当过程执行 = 执行流中的程序
            if isinstance(value, VFileHandle) and value.source in ("file", "run"):
                self.report(
                    "block",
                    "fs-exec-handle",
                    "执行由 file/run 打开的文件流，属于访问设备存储后的代码加载",
                    detail={"filename": value.filename.text() if value.filename else None},
                )
            # currentfile/filter 流内容无法静态获取，模拟为跳过
        elif isinstance(value, VUnknown):
            if value.executable:
                self.report(
                    "suspicious" if self.policy.block_dynamic_unresolved else "info",
                    "dynamic-unresolved",
                    "执行来源无法静态确定的动态值，可能经过运行期构造以规避静态检查",
                )
        else:
            self.stack.append(value)

    def _call_proc(self, proc: VProc) -> None:
        self.call_depth += 1
        if self.call_depth > self.policy.max_call_depth:
            self.report(
                "suspicious" if self.policy.fail_closed_on_limit else "info",
                "call-depth-limit",
                f"过程/exec 嵌套深度超过 {self.policy.max_call_depth}，停止深入解释",
            )
            self.call_depth -= 1
            return
        try:
            self.run_tokens(proc.body)
        finally:
            self.call_depth -= 1

    def _exec_dynamic_string(self, s: VString) -> None:
        content = s.content
        if not content:
            return
        # 可打印比例过低说明不是 PostScript 文本（壳代码/压缩载荷）
        printable = sum(
            1 for b in content if 9 <= b <= 126 or b in (10, 13)
        )
        if len(content) >= 8 and printable / len(content) < 0.6:
            self.report(
                "suspicious" if self.policy.block_dynamic_unresolved else "info",
                "dynamic-binary-exec",
                f"cvx/exec 执行的字符串含大量非文本字节（可打印率 "
                f"{printable / len(content):.0%}），疑似隐藏的二进制载荷",
                offset=s.offset,
                detail={"origin": s.origin, "length": len(content)},
            )
            return
        nested = Lexer(content)
        tokens = nested.tokenize()
        if not tokens:
            return
        self.report(
            "info",
            "dynamic-exec",
            f"动态执行字符串中的 PostScript 程序（来源：{s.origin}，{len(tokens)} 个 token）",
            offset=s.offset,
            detail={"origin": s.origin, "preview": content[:80].decode("latin-1", "replace")},
        )
        # 在当前字典环境下解释字符串内容——别名与重定义对它同样生效
        prev_off, prev_line = self.cur_offset, self.cur_line
        self._call_proc(VProc(body=tokens, offset=s.offset))
        self.cur_offset, self.cur_line = prev_off, prev_line

    # -- 操作符 -------------------------------------------------------------

    def _run_operator(self, op: VOp) -> None:
        name = op.builtin

        if name in FS_OPERATORS:
            self._handle_fs_operator(op)
            return
        if name in SERVER_CONTROL_OPS:
            self.report(
                "suspicious" if self.policy.block_server_control else "info",
                "server-control",
                f"服务器控制操作符 {name} 可脱离作业沙箱/持久化修改设备配置",
                detail={"alias_chain": list(op.alias_chain)},
            )
            self._apply_arity(name)
            return

        handler = self._handlers.get(name)
        if handler is not None:
            handler(op)
            return
        if name in HANDLE_READ_OPS or name in HANDLE_WRITE_OPS:
            self._handle_handle_io(op)
            return
        # 未显式建模的标准操作符：按 arity 维持栈平衡
        self._apply_arity(name)

    def _filename_from_stack(self) -> Optional[VString]:
        # file 的栈布局是 (filename) (mode) file；模式串只有 r/w/a 等少数几种，
        # 优先选择不像访问模式的字符串作为文件名
        modes = {"r", "w", "a", "rb", "wb", "ab", "r+", "w+", "a+"}
        candidates = [v for v in reversed(self.stack[-4:]) if isinstance(v, VString)]
        for v in candidates:
            if v.text().lower() not in modes:
                return v
        return candidates[0] if candidates else None

    def _handle_fs_operator(self, op: VOp) -> None:
        name = op.builtin
        # 在任何弹栈之前快照文件名，避免被后续 pop 干扰
        filename = self._filename_from_stack()
        fname = filename.text() if filename else None
        chain = " -> ".join(op.alias_chain) if op.alias_chain else name
        if name == "filenameforall":
            message = "文件枚举操作 filenameforall：列举设备存储中的文件（典型的目录遍历/信息窃取行为）"
            rule = "fs-enumerate"
        elif name == "deletefile":
            message = f"删除设备文件操作 deletefile（别名链 {chain}），目标：{fname or '栈上非字面量文件名'}"
            rule = "fs-delete"
        elif name == "renamefile":
            message = f"重命名设备文件操作 renamefile（别名链 {chain}），目标：{fname or '栈上非字面量文件名'}"
            rule = "fs-rename"
        elif name == "run":
            message = f"run 从设备文件系统加载并执行程序（别名链 {chain}），目标：{fname or '栈上非字面量文件名'}"
            rule = "fs-run"
        elif name == "status":
            message = f"status 查询设备文件/文件系统状态（别名链 {chain}），探测目标：{fname or '栈上非字面量文件名'}"
            rule = "fs-status"
        elif name in ("setfileposition", "fileposition"):
            message = f"{name} 对设备文件句柄做随机定位访问（别名链 {chain}）"
            rule = "fs-seek"
        else:
            message = (
                f"文件系统访问操作符 file（别名链 {chain}），打开目标："
                f"{fname or '栈上非字面量文件名'}"
            )
            rule = "fs-open"
        self.report(
            "block",
            rule,
            message,
            detail={
                "operator": name,
                "alias_chain": list(op.alias_chain),
                "filename": fname,
                "filename_origin": filename.origin if filename else None,
            },
        )
        # 继续模拟：file/run 压入一个“已污染”句柄，使后续读写继续命中
        if name in ("file", "run"):
            mode = self.pop() if name == "file" else VString(content=b"r")
            target = self.pop() if isinstance(mode, VString) else None
            handle = VFileHandle(
                filename=target if isinstance(target, VString) else filename,
                mode=mode.text() if isinstance(mode, VString) else "",
                source="run" if name == "run" else "file",
            )
            self.stack.append(handle)
        else:
            self._apply_arity(name)

    def _handle_handle_io(self, op: VOp) -> None:
        name = op.builtin
        handle = next(
            (v for v in reversed(self.stack) if isinstance(v, (VFileHandle, VFilter))),
            None,
        )
        tainted = False
        source_desc = ""
        cur = handle
        while isinstance(cur, VFilter):
            cur = cur.source
        if isinstance(cur, VFileHandle) and cur.source in ("file", "run"):
            tainted = True
            source_desc = cur.source
        if tainted:
            fname = cur.filename.text() if isinstance(cur, VFileHandle) and cur.filename else None
            self.report(
                "block",
                "fs-handle-io",
                f"在 {source_desc} 打开的设备文件句柄上执行 {name}，"
                f"可读取/篡改缓存文档（目标文件：{fname or '动态文件名'}）",
                detail={"operator": name, "filename": fname},
            )
        self._apply_arity(name)
        # 读操作产出字符串：污染句柄读出的内容标记为动态来源
        if name in ("readline", "readstring", "readhexstring", "read") and self.stack:
            self.stack.append(VString(content=b"", synthesized=True, origin="file-read"))

    # -- 显式建模的操作符 ---------------------------------------------------

    # 名称/字典

    def _op_def(self, op: VOp) -> None:
        value = self.pop()
        key = self.pop()
        # /f /file def：字面名称 /file 需先解析成它指向的操作符
        if isinstance(value, VName) and not value.executable:
            value = self.lookup(value.name)
        if isinstance(key, VName):
            # /f /file def：给内置操作符附加用户别名，保留完整重定义链
            if isinstance(value, VOp) and key.name not in value.alias_chain:
                value = VOp(
                    builtin=value.builtin,
                    alias_chain=value.alias_chain + (key.name,),
                    offset=op.offset,
                )
            self.define(key.name, value)
        elif isinstance(key, VString):
            self.define(key.text(), value)

    def _op_store(self, op: VOp) -> None:
        self._op_def(op)

    def _op_put(self, op: VOp) -> None:
        value = self.pop()
        index = self.pop()
        container = self.pop()
        if isinstance(container, VDict) and isinstance(index, VName):
            # /d /file put：与 def 一样先把字面名称解析为操作符并记录别名
            if isinstance(value, VName) and not value.executable:
                value = self.lookup(value.name)
            if isinstance(value, VOp) and index.name not in value.alias_chain:
                value = VOp(
                    builtin=value.builtin,
                    alias_chain=value.alias_chain + (index.name,),
                    offset=op.offset,
                )
            container.entries[index.name] = value
        elif isinstance(container, VArray):
            idx = int(index.value) if isinstance(index, VNumber) else -1
            if 0 <= idx < len(container.items):
                container.items[idx] = value
            else:
                container.items.append(value)
        elif isinstance(container, VString):
            # 字符串被按字节改写后内容不再可静态信任
            container.content = b""
            container.synthesized = True
            container.origin = "mutated"

    def _op_get(self, op: VOp) -> None:
        index = self.pop()
        container = self.pop()
        if isinstance(container, VDict):
            if isinstance(index, VName):
                found = container.entries.get(index.name)
                if found is not None:
                    self.stack.append(found)
                    return
            self.stack.append(VUnknown())
        elif isinstance(container, VArray):
            idx = int(index.value) if isinstance(index, VNumber) else -1
            self.stack.append(
                container.items[idx]
                if 0 <= idx < len(container.items)
                else VUnknown()
            )
        elif isinstance(container, VString):
            if isinstance(index, VNumber) and 0 <= int(index.value) < len(container.content):
                self.stack.append(
                    VNumber(value=float(container.content[int(index.value)]))
                )
            else:
                self.stack.append(VUnknown())
        else:
            self.stack.append(VUnknown())

    def _op_getinterval(self, op: VOp) -> None:
        count = self.pop()
        start = self.pop()
        container = self.pop()
        if isinstance(container, VString) and isinstance(start, VNumber) and isinstance(count, VNumber):
            s, c = int(start.value), int(count.value)
            self.stack.append(
                VString(
                    content=container.content[s : s + c],
                    synthesized=True,
                    origin="interval",
                )
            )
        elif isinstance(container, VArray):
            self.stack.append(VArray(items=container.items))
        else:
            self.stack.append(VUnknown())

    def _op_putinterval(self, op: VOp) -> None:
        second = self.pop()
        index = self.pop()
        target = self.pop()
        if isinstance(target, VString):
            target.content = b""
            target.synthesized = True
            target.origin = "mutated"

    def _op_begin(self, op: VOp) -> None:
        d = self.pop()
        if isinstance(d, VDict):
            self.dict_stack.append(d)

    def _op_end(self, op: VOp) -> None:
        if len(self.dict_stack) > 1 and not self.dict_stack[-1].special:
            self.dict_stack.pop()

    def _op_load(self, op: VOp) -> None:
        key = self.pop()
        if isinstance(key, VName):
            self.stack.append(self.lookup(key.name))
        else:
            self.stack.append(VUnknown())

    def _op_where(self, op: VOp) -> None:
        self.pop()
        self.stack.append(self.dict_stack[0])
        self.stack.append(VBool(value=True))

    def _op_known(self, op: VOp) -> None:
        self.pop()
        self.pop()
        self.stack.append(VBool(value=True))

    def _op_undef(self, op: VOp) -> None:
        key = self.pop()
        d = self.pop()
        if isinstance(d, VDict) and isinstance(key, VName):
            d.entries.pop(key.name, None)

    def _op_length(self, op: VOp) -> None:
        v = self.pop()
        if isinstance(v, VString):
            n = len(v.content)
        elif isinstance(v, (VArray, VProc)):
            n = len(v.items if isinstance(v, VArray) else v.body)
        elif isinstance(v, VDict):
            n = len(v.entries)
        else:
            n = 0
        self.stack.append(VNumber(value=float(n)))

    # 数组/字典构造

    def _op_array(self, op: VOp) -> None:
        size = self.pop()
        n = int(size.value) if isinstance(size, VNumber) else 0
        self.stack.append(VArray(items=[VUnknown()] * max(0, min(n, 4096))))

    def _op_packedarray(self, op: VOp) -> None:
        items = self.pop_marked()
        self.stack.append(VArray(items=items))

    def _op_dict(self, op: VOp) -> None:
        self.pop()
        self.stack.append(VDict())

    def _op_aload(self, op: VOp) -> None:
        arr = self.pop()
        if isinstance(arr, VArray):
            self.stack.extend(arr.items)
            self.stack.append(arr)
        else:
            self.stack.append(VUnknown())

    def _op_astore(self, op: VOp) -> None:
        arr = self.pop()
        if isinstance(arr, VArray):
            for i in range(min(len(arr.items), len(self.stack))):
                arr.items[i] = self.stack[i]
            self.stack = self.stack[: -len(arr.items)]
            self.stack.append(arr)
        else:
            self.stack.append(VUnknown())

    # 字符串

    def _op_string(self, op: VOp) -> None:
        size = self.pop()
        n = int(size.value) if isinstance(size, VNumber) else 0
        self.stack.append(
            VString(
                content=b"\x00" * max(0, min(n, 1_000_000)),
                synthesized=True,
                origin="string-buffer",
            )
        )

    def _op_cvs(self, op: VOp) -> None:
        buffer = self.pop()
        value = self.pop()
        if isinstance(buffer, VString):
            if isinstance(value, VString):
                buffer.content = value.content
                buffer.origin = "cvs"
            else:
                buffer.content = b""
                buffer.synthesized = True
                buffer.origin = "cvs-dynamic"
            self.stack.append(buffer)
        else:
            self.stack.append(VUnknown())

    def _op_cvn(self, op: VOp) -> None:
        s = self.pop()
        if isinstance(s, VString):
            self.stack.append(VName(name=s.text().strip()))
        else:
            self.stack.append(VUnknown())

    def _op_copy(self, op: VOp) -> None:
        # 三种形态：n copy（栈复制）、string/array copy、dict copy
        if len(self.stack) >= 2 and isinstance(self.stack[-1], VString):
            src = self.pop()
            dst = self.pop()
            if isinstance(dst, VString) and isinstance(src, VString):
                dst.content = src.content
                dst.synthesized = True
                dst.origin = "copy"
                self.stack.append(dst)
            return
        if len(self.stack) >= 2 and isinstance(self.stack[-1], VArray):
            src = self.pop()
            dst = self.pop()
            if isinstance(dst, VArray) and isinstance(src, VArray):
                dst.items = list(src.items)
                self.stack.append(dst)
            return
        if len(self.stack) >= 2 and isinstance(self.stack[-1], VDict):
            src = self.pop()
            dst = self.pop()
            if isinstance(dst, VDict) and isinstance(src, VDict):
                dst.entries.update(src.entries)
                self.stack.append(dst)
            return
        if self.stack and isinstance(self.stack[-1], VNumber):
            n = int(self.stack.pop().value)
            tail = self.stack[-n:] if n > 0 else []
            self.stack.extend([v for v in tail])
            return
        # 单目 copy（过滤器/文件等）按恒等处理
        if self.stack:
            self.stack.append(self.stack[-1])

    def _op_search(self, op: VOp) -> None:
        needle = self.pop()
        hay = self.pop()
        if isinstance(hay, VString) and isinstance(needle, VString) and needle.content:
            idx = hay.content.find(needle.content)
            if idx >= 0:
                post = hay.content[idx + len(needle.content) :]
                pre = hay.content[:idx]
                self.stack.append(VString(content=pre, synthesized=True, origin="search"))
                self.stack.append(needle)
                self.stack.append(VString(content=post, synthesized=True, origin="search"))
                self.stack.append(VBool(value=True))
                return
        self.stack.append(hay)
        self.stack.append(VBool(value=False))

    def _op_anchorsearch(self, op: VOp) -> None:
        needle = self.pop()
        hay = self.pop()
        if isinstance(hay, VString) and isinstance(needle, VString):
            if hay.content.startswith(needle.content):
                self.stack.append(needle)
                self.stack.append(
                    VString(content=hay.content[len(needle.content) :], synthesized=True)
                )
                self.stack.append(VBool(value=True))
                return
        self.stack.append(hay)
        self.stack.append(VBool(value=False))

    def _op_concat(self, op: VOp) -> None:
        # concat 是 Level 2 字符串/数组拼接，常被用于把载荷拆开藏起来再合并
        second = self.pop()
        first = self.pop()
        if isinstance(first, VString) and isinstance(second, VString):
            self.stack.append(
                VString(
                    content=first.content + second.content,
                    synthesized=True,
                    origin="concat",
                )
            )
        elif isinstance(first, VArray) and isinstance(second, VArray):
            self.stack.append(VArray(items=first.items + second.items))
        else:
            self.stack.append(VUnknown(kind="concat"))

    # 可执行性

    def _op_cvx(self, op: VOp) -> None:
        v = self.pop()
        if isinstance(v, VArray):
            v.executable = True
        elif isinstance(v, VProc):
            v.executable = True
        else:
            v.executable = True
        self.stack.append(v)

    def _op_cvlit(self, op: VOp) -> None:
        v = self.pop()
        v.executable = False
        self.stack.append(v)

    def _op_exec(self, op: VOp) -> None:
        v = self.pop()
        self._execute(v)

    def _op_bind(self, op: VOp) -> None:
        proc = self.pop()
        if isinstance(proc, VProc):
            self._bind_body(proc.body)
        self.stack.append(proc)

    def _bind_body(self, body: list[Token]) -> None:
        for i, tok in enumerate(body):
            if tok.kind == "proc":
                self._bind_body(tok.value)
            elif tok.kind == "name" and tok.value in STANDARD_OPS:
                body[i] = Token(
                    "bound-op",
                    VOp(builtin=tok.value, alias_chain=(tok.value,), offset=tok.offset),
                    tok.offset,
                    tok.line,
                )

    # 流与过滤器

    def _op_currentfile(self, op: VOp) -> None:
        self.stack.append(VFileHandle(source="currentfile"))

    def _op_filter(self, op: VOp) -> None:
        name_val = self.pop()
        params = self.pop() if self.stack and isinstance(self.stack[-1], VDict) else None
        source = self.pop()
        fname = name_val.name if isinstance(name_val, VName) else ""
        if isinstance(source, VFileHandle) and source.source in ("file", "run"):
            self.report(
                "block",
                "fs-handle-filter",
                f"用 {fname} 过滤器包装设备文件句柄，属于对设备存储的间接读取",
                detail={"filename": source.filename.text() if source.filename else None},
            )
            self.stack.append(VFileHandle(filename=source.filename, source="file"))
            return
        # 对字符串源做即时解码，还原编码载荷。
        # 注意：<hex> 与 <~a85~> 在词法层已经解过一次，这里若再解会变成
        # 双重解码；只有“裸”编码串（filter 的经典用法）才需要在此解码。
        if isinstance(source, VString) and fname in DECODING_FILTERS:
            already_decoded = (
                (fname == "ASCIIHexDecode" and source.origin == "hex")
                or (fname == "ASCII85Decode" and source.origin == "ascii85")
            )
            if already_decoded:
                self.stack.append(source)
                return
            from .lexer import decode_ascii85, decode_hex_string

            if fname == "ASCII85Decode":
                decoded = decode_ascii85(source.content)
            elif fname == "ASCIIHexDecode":
                decoded = decode_hex_string(source.content)
            else:
                # Flate 需要 zlib，尽力而为；失败则保留过滤器对象
                try:
                    import zlib

                    decoded = zlib.decompress(source.content)
                except Exception:
                    self.stack.append(VFilter(name=fname, source=source))
                    return
            self.stack.append(
                VString(content=decoded, synthesized=True, origin=f"filter:{fname}")
            )
            return
        self.stack.append(VFilter(name=fname, source=source))

    def _op_closefile(self, op: VOp) -> None:
        self._handle_handle_io(op)

    def _op_flushfile(self, op: VOp) -> None:
        self._handle_handle_io(op)

    # 控制流

    def _truthy(self, v: VValue) -> Optional[bool]:
        if isinstance(v, VBool):
            return v.value
        if isinstance(v, VNumber):
            return v.value != 0
        # null/动态值等无法静态判断：返回 None，调用方对两分支做过近似
        return None

    def _op_if(self, op: VOp) -> None:
        proc = self.pop()
        cond = self.pop()
        truth = self._truthy(cond)
        if truth is None:
            self._execute(proc)  # 条件未知：过近似，执行分支
        elif truth:
            self._execute(proc)

    def _op_ifelse(self, op: VOp) -> None:
        # 栈布局：then-proc else-proc cond（cond 在栈顶）
        cond = self.pop()
        else_proc = self.pop()
        then_proc = self.pop()
        truth = self._truthy(cond)
        if truth is None:
            self._execute(then_proc)
            self._execute(else_proc)
        elif truth:
            self._execute(then_proc)
        else:
            self._execute(else_proc)

    def _op_repeat(self, op: VOp) -> None:
        proc = self.pop()
        count = self.pop()
        n = int(count.value) if isinstance(count, VNumber) else self.policy.max_loop_iterations
        n = max(0, min(n, self.policy.max_loop_iterations))
        for _ in range(n):
            self.loop_iterations += 1
            try:
                self._execute(proc)
            except _ExitSignal:
                break

    def _op_loop(self, op: VOp) -> None:
        proc = self.pop()
        iterations = 0
        while iterations < self.policy.max_loop_iterations:
            iterations += 1
            self.loop_iterations += 1
            try:
                self._execute(proc)
            except _ExitSignal:
                return
            except _StopSignal:
                raise
        self.report(
            "info",
            "loop-cap",
            f"loop 展开达到上限 {self.policy.max_loop_iterations}，后续迭代跳过（过近似已覆盖前若干轮）",
        )

    def _op_for(self, op: VOp) -> None:
        proc = self.pop()
        stop = self.pop()
        step = self.pop()
        start = self.pop()
        if all(isinstance(v, VNumber) for v in (start, step, stop)):
            i = start.value
            iterations = 0
            positive = step.value >= 0
            while (i <= stop.value if positive else i >= stop.value) and iterations < self.policy.max_loop_iterations:
                self.stack.append(VNumber(value=i))
                try:
                    self._execute(proc)
                except _ExitSignal:
                    return
                i += step.value
                iterations += 1
                self.loop_iterations += 1
        else:
            self._execute(proc)

    def _op_forall(self, op: VOp) -> None:
        proc = self.pop()
        container = self.pop()
        if isinstance(container, VArray):
            for item in container.items[: self.policy.max_loop_iterations]:
                self.stack.append(item)
                try:
                    self._execute(proc)
                except _ExitSignal:
                    return
                self.loop_iterations += 1
        elif isinstance(container, VString):
            for b in container.content[: self.policy.max_loop_iterations]:
                self.stack.append(VNumber(value=float(b)))
                try:
                    self._execute(proc)
                except _ExitSignal:
                    return
                self.loop_iterations += 1
        elif isinstance(container, VDict):
            for i, (k, v) in enumerate(list(container.entries.items())[: self.policy.max_loop_iterations]):
                self.stack.append(VName(name=k))
                self.stack.append(v)
                try:
                    self._execute(proc)
                except _ExitSignal:
                    return
                self.loop_iterations += 1
        # 其它容器（packedarray 等）过近似执行一次
        else:
            self._execute(proc)

    def _op_exit(self, op: VOp) -> None:
        raise _ExitSignal()

    def _op_stop(self, op: VOp) -> None:
        raise _StopSignal()

    def _op_stopped(self, op: VOp) -> None:
        proc = self.pop()
        try:
            self._execute(proc)
            self.stack.append(VBool(value=False))
        except _StopSignal:
            self.stack.append(VBool(value=True))

    def _op_quit(self, op: VOp) -> None:
        # 终止作业解释，不涉及文件系统；模拟为停止当前过程
        raise _StopSignal()

    # 栈操作

    def _op_pop(self, op: VOp) -> None:
        if self.stack:
            self.stack.pop()

    def _op_dup(self, op: VOp) -> None:
        if self.stack:
            self.stack.append(self.stack[-1])

    def _op_exch(self, op: VOp) -> None:
        if len(self.stack) >= 2:
            self.stack[-1], self.stack[-2] = self.stack[-2], self.stack[-1]

    def _op_index(self, op: VOp) -> None:
        idx = self.pop()
        if isinstance(idx, VNumber):
            i = int(idx.value)
            if 0 <= i < len(self.stack):
                self.stack.append(self.stack[-1 - i])

    def _op_roll(self, op: VOp) -> None:
        if len(self.stack) < 2:
            return
        n_val = self.pop()
        j_val = self.pop()
        if isinstance(n_val, VNumber) and isinstance(j_val, VNumber):
            n, j = int(n_val.value), int(j_val.value)
            if 0 < n <= len(self.stack):
                tail = self.stack[-n:]
                j %= n
                self.stack[-n:] = tail[-j:] + tail[:-j]
            # n 为动态值时无法旋转，保持栈不动

    def _op_clear(self, op: VOp) -> None:
        self.stack.clear()

    def _op_count(self, op: VOp) -> None:
        self.stack.append(VNumber(value=float(len(self.stack))))

    def _op_mark(self, op: VOp) -> None:
        self.stack.append(VMark())

    def _op_cleartomark(self, op: VOp) -> None:
        self.pop_marked()

    # 资源/字体（正常作业高频，显式放行并维持栈平衡）

    def _op_findfont(self, op: VOp) -> None:
        self.pop()
        self.stack.append(VDict(special="font"))

    def _op_findresource(self, op: VOp) -> None:
        self.pop()
        self.pop()
        self.stack.append(VDict(special="resource"))

    def _op_defineresource(self, op: VOp) -> None:
        self.pop()
        self.pop()
        value = self.pop()
        self.stack.append(value if not isinstance(value, VUnknown) else VDict(special="resource"))

    def _op_definefont(self, op: VOp) -> None:
        name = self.pop()
        font = self.pop()
        self.stack.append(font if isinstance(font, VDict) else VDict(special="font"))

    def _op_scalefont(self, op: VOp) -> None:
        self.pop()
        font = self.pop()
        self.stack.append(font if isinstance(font, VDict) else VDict(special="font"))

    def _op_makefont(self, op: VOp) -> None:
        self.pop()
        font = self.pop()
        self.stack.append(font if isinstance(font, VDict) else VDict(special="font"))

    def _op_selectfont(self, op: VOp) -> None:
        self.pop()
        self.pop()

    def _op_setpagedevice(self, op: VOp) -> None:
        self.pop()  # 参数字典

    def _op_save(self, op: VOp) -> None:
        self.stack.append(VUnknown(kind="save"))

    def _op_restore(self, op: VOp) -> None:
        self.pop()

    def _op_setmatrix(self, op: VOp) -> None:
        self.pop()

    def _op_token(self, op: VOp) -> None:
        # 字符串 token：尽力解析第一个 token；句柄 token 走句柄 IO 逻辑
        if self.stack and isinstance(self.stack[-1], VString):
            s = self.pop()
            nested = Lexer(s.content)
            tokens = nested.tokenize()
            if not tokens:
                self.stack.append(VBool(value=False))
                return
            first = tokens[0]
            value = self._token_to_value(first)
            rest = s.content
            self.stack.append(VString(content=rest, synthesized=True, origin="token-rest"))
            self.stack.append(value if value is not None else VUnknown())
            self.stack.append(VBool(value=True))
        else:
            self._handle_handle_io(op)

    def _token_to_value(self, tok: Token) -> Optional[VValue]:
        if tok.kind == "name":
            return VName(name=tok.value, executable=True)
        if tok.kind == "litname":
            return VName(name=tok.value)
        if tok.kind == "string":
            return tok.value
        if tok.kind == "number":
            return VNumber(value=tok.value)
        if tok.kind == "bool":
            return VBool(value=bool(tok.value))
        return None

    # -- arity 兜底 ---------------------------------------------------------

    def _apply_arity(self, name: str) -> None:
        arity = OP_ARITY.get(name)
        if not arity:
            return
        n_in, n_out = arity
        for _ in range(min(n_in, len(self.stack))):
            self.stack.pop()
        for _ in range(n_out):
            self.stack.append(VUnknown(kind=f"result:{name}"))


def analyze_tokens(tokens: list[Token], policy: Optional[Policy] = None) -> SymbolicEngine:
    """对已词法分析的 token 流跑符号执行，返回引擎（含 findings）。"""
    engine = SymbolicEngine(policy)
    # bind 替换出的 bound-op token 在此接入
    engine.run_tokens(tokens)
    return engine
