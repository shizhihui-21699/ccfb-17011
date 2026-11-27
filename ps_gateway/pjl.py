"""PJL（Printer Job Language）头解析与文件系统命令拦截。

PJL 位于 PostScript 作业之前，以 ``@PJL`` 开头的行构成。设备文件系统的
访问在 PJL 层面同样存在，而且比 PostScript 更直接，必须独立拦截：

* ``@PJL FSQUERY / FSDIRLIST / FSDELETE / FSUPLOAD / FSDOWNLOAD /
  FSINIT / FSMKDIR / FSRMDIR / FSAPPEND`` —— 显式文件系统访问；
* ``@PJL RDYMSG / JOBPWD`` 等通过变量名携带文件路径的间接形式；
* ``@PJL INFO ...`` 中查询文件系统类变量（FILESYS/FILEDIRECTORY 等）。

解析对大小写、多余空白、引号和注释（``@PJL REMARK``/``%`` 变体）做了
规范化，防止用大小写或空白混淆绕过。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

#: UEL（Universal Exit Language），PJL 段的边界标记
UEL = b"\x1b%-12345X"

#: 直接操作设备存储的 PJL 命令关键字（大写规范化后比较）
PJL_FS_COMMANDS = frozenset(
    {
        "FSQUERY",
        "FSDIRLIST",
        "FSDELETE",
        "FSUPLOAD",
        "FSDOWNLOAD",
        "FSINIT",
        "FSMKDIR",
        "FSRMDIR",
        "FSAPPEND",
        "FSMOUNT",
        "FSREFRESH",
    }
)

#: 可通过变量名/参数携带文件系统访问的命令
PJL_PARAMETERIZED_FS = frozenset({"RDYMSG", "JOBPWD", "JOBATTR", "SET"})

#: INFO 查询里代表文件系统信息的响应变量（子串匹配）
PJL_INFO_FS_VARIABLES = (
    "FILESYS",
    "FILESYSTEM",
    "FILEDIRECTORY",
    "DIRLIST",
    "FSELEMENTS",
    "STORAGE",
    "DISK",
)

#: 路径特征：PJL 设备路径（0:\、1:\、%disk% 等）
_PATH_HINTS = (":\\", ":/", "%DISK%", "%FLASH%", "%RAM%", "0:", "1:", "2:")


@dataclass
class PJLFinding:
    severity: str
    rule: str
    message: str
    line: int
    offset: int
    raw_line: str
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class PJLParseResult:
    findings: list[PJLFinding]
    pjl_lines: list[tuple[int, str]]
    pjl_end_offset: int
    saw_pjl: bool
    #: 非 PJL 的有效载荷起始偏移（PJL 段之后）
    payload_offset: int


def _split_pjl_line(line: str) -> list[str]:
    """按空白切分 PJL 行，双引号内的空白保留在同一参数里。"""
    tokens: list[str] = []
    buf: list[str] = []
    in_quote = False
    for ch in line.strip():
        if ch == '"':
            in_quote = not in_quote
            buf.append(ch)
        elif ch.isspace() and not in_quote:
            if buf:
                tokens.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
    if buf:
        tokens.append("".join(buf))
    return tokens


def _looks_like_path(value: str) -> bool:
    upper = value.upper()
    return any(hint in upper for hint in _PATH_HINTS)


def scan_pjl(data: bytes) -> PJLParseResult:
    """扫描作业前导的 PJL 段。

    PJL 行由 UEL 或行首的 ``@PJL`` 标识；扫描持续到遇到非 PJL 的有效载荷
    （典型为 ``%!PS``）为止，之后的 ``@PJL`` 文本如果出现在 PS 注释里也
    仍会被检查（注释不能用来隐藏 FS 命令）。
    """
    findings: list[PJLFinding] = []
    pjl_lines: list[tuple[int, str]] = []
    saw_pjl = False
    payload_offset = 0
    pjl_end = 0

    offset = 0
    line_no = 0
    pos = 0
    n = len(data)

    while pos < n:
        line_no += 1
        end = data.find(b"\n", pos)
        if end < 0:
            raw = data[pos:]
            next_pos = n
        else:
            raw = data[pos : end + 1]
            next_pos = end + 1
        line_offset = pos
        # 去掉行尾 CR/LF
        stripped_bytes = raw.rstrip(b"\r\n")
        try:
            line_text = stripped_bytes.decode("latin-1")
        except Exception:
            line_text = ""
        stripped = line_text.strip()

        is_uel = stripped_bytes.startswith(UEL)
        # 去掉行首 UEL 后再判断 @PJL
        probe = stripped_bytes[len(UEL) :] if is_uel else stripped_bytes
        probe_text = probe.decode("latin-1").lstrip()

        if probe_text.upper().startswith("@PJL"):
            saw_pjl = True
            pjl_lines.append((line_no, probe_text))
            pjl_end = next_pos
            finding = _evaluate_pjl_line(probe_text, line_no, line_offset)
            if finding is not None:
                findings.append(finding)
        elif is_uel:
            # 单独的 UEL：PJL 段边界，记录但不告警
            pjl_end = next_pos
        elif saw_pjl and stripped:
            # PJL 段之后第一段非空、非 PJL 内容即有效载荷
            payload_offset = line_offset
            break
        pos = next_pos

    if not saw_pjl:
        payload_offset = 0
    return PJLParseResult(
        findings=findings,
        pjl_lines=pjl_lines,
        pjl_end_offset=pjl_end,
        saw_pjl=saw_pjl,
        payload_offset=payload_offset,
    )


def _evaluate_pjl_line(line: str, line_no: int, offset: int) -> Optional[PJLFinding]:
    tokens = _split_pjl_line(line)
    # tokens[0] == @PJL
    if len(tokens) < 2:
        # 单独的 @PJL 是合法空命令
        return None
    command = tokens[1].upper()
    args = tokens[2:]
    upper_line = line.upper()

    # REMARK/COMMENT：注释里藏 FS 命令也要识别（注释不是免死金牌）
    if command in ("REMARK", "COMMENT"):
        for fs in PJL_FS_COMMANDS:
            if fs in upper_line:
                return PJLFinding(
                    severity="block",
                    rule="pjl-fs-in-comment",
                    message=f"PJL 注释/REMARK 中隐藏文件系统命令 {fs}",
                    line=line_no,
                    offset=offset,
                    raw_line=line[:160],
                    detail={"hidden_command": fs},
                )
        return None

    if command in PJL_FS_COMMANDS:
        path_arg = next((a for a in args if _looks_like_path(a)), None)
        return PJLFinding(
            severity="block",
            rule="pjl-filesystem-command",
            message=f"PJL 设备文件系统命令 {command} 被禁止（访问打印机存储）",
            line=line_no,
            offset=offset,
            raw_line=line[:160],
            detail={"command": command, "path": path_arg},
        )

    if command == "INFO":
        variable = args[0].upper() if args else ""
        if any(hint in variable for hint in PJL_INFO_FS_VARIABLES):
            return PJLFinding(
                severity="block",
                rule="pjl-info-filesystem",
                message=f"PJL INFO {variable} 查询设备存储/文件系统信息",
                line=line_no,
                offset=offset,
                raw_line=line[:160],
                detail={"variable": variable},
            )
        return None

    if command == "SET":
        # @PJL SET VAR=value：变量名或值里出现设备路径
        for arg in args:
            if "=" in arg and _looks_like_path(arg.split("=", 1)[1]):
                return PJLFinding(
                    severity="block",
                    rule="pjl-set-path",
                    message="PJL SET 向配置变量写入设备文件路径，属于对存储的间接访问",
                    line=line_no,
                    offset=offset,
                    raw_line=line[:160],
                    detail={"argument": arg},
                )
        return None

    if command in PJL_PARAMETERIZED_FS:
        if any(_looks_like_path(a) for a in args):
            return PJLFinding(
                severity="block",
                rule="pjl-parameter-path",
                message=f"PJL {command} 参数中携带设备文件路径",
                line=line_no,
                offset=offset,
                raw_line=line[:160],
                detail={"command": command},
            )
        return None

    # JOB/EOJ/ENTER/LANG/RESET 等作业控制命令放行
    return None
