"""符号执行使用的抽象值。

引擎不追求完整模拟 PostScript 语义，只追踪与安全判定相关的信息：

* 字符串的内容（字面量 / 解码后内容 / 拼接产物）;
* 名称到操作符的别名映射（用户字典里的 ``def`` 重定义）;
* 可执行属性（``cvx`` / ``exec`` / 名称执行）;
* 文件句柄的来源（哪个文件名字符串、以什么模式打开）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


# ---------------------------------------------------------------------------
# 抽象值
# ---------------------------------------------------------------------------


@dataclass
class VValue:
    """所有抽象值的基类。"""

    executable: bool = False
    #: 该值产生时对应的源字节偏移，用于报告定位。
    offset: int = -1

    def mark(self, offset: int) -> "VValue":
        if self.offset < 0:
            self.offset = offset
        return self


@dataclass
class VString(VValue):
    """字符串 / 字节串。``content`` 保存解码后的字节。"""

    content: bytes = b""
    #: 内容是否由解码、拼接等方式合成（非源码直接书写的字面量）。
    synthesized: bool = False
    #: 编码来源描述，例如 ``hex`` / ``ascii85`` / ``concat``。
    origin: str = "literal"

    def text(self) -> str:
        try:
            return self.content.decode("latin-1")
        except Exception:
            return repr(self.content)


@dataclass
class VName(VValue):
    """名称对象。可执行名称执行时会去字典栈解析。"""

    name: str = ""


@dataclass
class VOp(VValue):
    """（可能被别名重定义的）操作符。

    ``builtin`` 为系统操作符名；``alias_chain`` 记录它是经由哪些用户
    名称重定义后得到的，方便在拦截原因里还原攻击链。
    """

    builtin: str = ""
    alias_chain: tuple[str, ...] = ()
    executable: bool = True

    def describe(self) -> str:
        if self.alias_chain:
            return f"{self.builtin}（经由别名链 {' -> '.join(self.alias_chain)}）"
        return self.builtin


@dataclass
class VProc(VValue):
    """可执行过程（``{ ... }``），保存的是已词法分析的 token 列表。"""

    body: list[Any] = field(default_factory=list)
    executable: bool = True


@dataclass
class VArray(VValue):
    """数组 / 打包数组。"""

    items: list[Any] = field(default_factory=list)
    executable: bool = False


@dataclass
class VDict(VValue):
    """字典对象。

    ``special`` 非空时表示这是已知的系统字典（systemdict/userdict 等），
    其中未显式赋值的名称按系统内置操作符处理。
    """

    entries: dict[str, Any] = field(default_factory=dict)
    special: str = ""


@dataclass
class VNumber(VValue):
    value: float = 0.0
    is_int: bool = True


@dataclass
class VBool(VValue):
    value: bool = False


@dataclass
class VFileHandle(VValue):
    """文件句柄：追踪它由哪个文件名、以什么访问模式打开。"""

    filename: Optional[VString] = None
    mode: str = ""
    source: str = "file"  # file / currentfile / filter / run
    executable: bool = True


@dataclass
class VFilter(VValue):
    """过滤器对象（``... /FlateDecode filter`` 之类）。

    正常字体作业大量使用，本身不拦截；仅记录它包装的数据源。
    """

    name: str = ""
    source: Any = None
    executable: bool = True


@dataclass
class VMark(VValue):
    """``[`` / ``mark`` 压入的栈标记。"""


@dataclass
class VNull(VValue):
    """``null``。"""


@dataclass
class VUnknown(VValue):
    """无法静态确定的动态值（例如运行期才知道长度的字符串）。"""

    kind: str = "dynamic"
