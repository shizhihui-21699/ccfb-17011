"""Data models for the print-job preflight gateway."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    title: str
    reason: str
    severity: str = "critical"  # critical | high | medium | low


# Rules are kept here so CLI/JSON output and tests share the same wording.
PJL_RULES: Dict[str, Rule] = {
    "FSDOWNLOAD": Rule(
        "PJL_FS_DOWNLOAD",
        "filesystem_write",
        "PJL 文件下载命令",
        "@PJL FSDOWNLOAD 可以向打印机磁盘写入或缓存数据。",
    ),
    "FSUPLOAD": Rule(
        "PJL_FS_UPLOAD",
        "filesystem_read",
        "PJL 文件上传/回读命令",
        "@PJL FSUPLOAD 可以读取打印机磁盘上的文件并将字节回传主机。",
    ),
    "FSDELETE": Rule(
        "PJL_FS_DELETE",
        "file_deletion",
        "PJL 文件删除命令",
        "@PJL FSDELETE 会删除打印机文件系统中的指定对象。",
    ),
    "FSRENAME": Rule(
        "PJL_FS_RENAME",
        "filesystem_write",
        "PJL 文件重命名命令",
        "@PJL FSRENAME 会更改打印机存储对象的名称或替换已有文件。",
        severity="high",
    ),
    "FSDIRLIST": Rule(
        "PJL_FS_ENUM",
        "enumeration",
        "PJL 目录枚举命令",
        "@PJL FSDIRLIST 会列出打印机文件系统中保存的文件名。",
    ),
    "FSQUERY": Rule(
        "PJL_FS_QUERY",
        "filesystem_probe",
        "PJL 文件查询命令",
        "@PJL FSQUERY 可探测打印机存储文件是否存在或读取其元数据。",
        severity="high",
    ),
    "FSINIT": Rule(
        "PJL_FS_INIT",
        "filesystem_format",
        "PJL 存储卷初始化命令",
        "@PJL FSINIT 会初始化/格式化打印机存储卷。",
    ),
    "FSMKDIR": Rule(
        "PJL_FS_MKDIR",
        "filesystem_write",
        "PJL 创建目录命令",
        "@PJL FSMKDIR 会在打印机文件系统中创建目录。",
        severity="high",
    ),
    "FSRMDIR": Rule(
        "PJL_FS_RMDIR",
        "file_deletion",
        "PJL 删除目录命令",
        "@PJL FSRMDIR 会从打印机文件系统删除目录。",
        severity="high",
    ),
}

PS_RULES: Dict[bytes, Rule] = {
    b"file": Rule(
        "PS_FILE_OPEN",
        "filesystem_read_write",
        "PostScript file 操作符",
        "file 操作符会按指定模式打开打印机磁盘上的命名文件，可能读取或改写他人缓存文档。",
    ),
    b"deletefile": Rule(
        "PS_FILE_DELETE",
        "file_deletion",
        "PostScript deletefile 操作符",
        "deletefile 会删除打印机存储中的其他作业缓存文档或文件。",
    ),
    b"renamefile": Rule(
        "PS_FILE_RENAME",
        "filesystem_write",
        "PostScript renamefile 操作符",
        "renamefile 会重命名或替换打印机存储中的文件。",
    ),
    b"filenameforall": Rule(
        "PS_FILE_ENUM",
        "enumeration",
        "PostScript filenameforall 操作符",
        "filenameforall 会按模式枚举打印机存储中的文件名。",
    ),
    b"status": Rule(
        "PS_FILE_STATUS",
        "filesystem_probe",
        "PostScript status 操作符",
        "status 可探测打印机文件是否存在、大小或其他元数据。",
        severity="high",
    ),
    b"run": Rule(
        "PS_FILE_RUN",
        "filesystem_execute",
        "PostScript run 操作符",
        "run 会打开并执行打印机存储中的 PostScript 程序。",
    ),
}

GENERIC_FS_RULE = Rule(
    "PJL_FS_ACCESS",
    "filesystem_access",
    "PJL 文件系统命令",
    "该 @PJL FS* 命令属于打印机文件系统访问策略禁止的操作。",
)

ENCODED_EXEC_RULE = Rule(
    "PS_ENCODED_EXEC",
    "obfuscated_execution",
    "可执行的编码 PostScript 字符串",
    "Hex/ASCII85/拼接字符串被转换为可执行对象并送入 exec；已递归解码并分析其内容。",
    severity="medium",
)

ENCODED_LIMIT_RULE = Rule(
    "PS_ENCODED_PAYLOAD_LIMIT",
    "analysis_limit",
    "编码可执行载荷超过分析上限",
    "编码可执行载荷过大或嵌套过深，无法安全完成静态验证；按拦截处理以避免绕过。",
    severity="high",
)


@dataclass
class Finding:
    rule_id: str
    title: str
    reason: str
    severity: str
    category: str
    action: str = "block"
    source: str = "postscript"  # postscript | pjl | gateway
    offset: Optional[int] = None
    line: Optional[int] = None
    column: Optional[int] = None
    layer: int = 0
    evidence: str = ""
    target: str = ""
    alias: str = ""
    encoding: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def human(self) -> str:
        action_cn = {"block": "拦截", "note": "记录"}.get(self.action, self.action.upper())
        where = []
        if self.source:
            where.append(self.source)
        if self.line is not None:
            where.append(f"第 {self.line} 行")
        if self.column is not None:
            where.append(f"第 {self.column} 列")
        loc = "（" + ", ".join(where) + "）" if where else ""
        extras = []
        if self.alias:
            extras.append(f"别名={self.alias!r}")
        if self.target:
            extras.append(f"目标={self.target!r}")
        if self.encoding:
            extras.append(f"编码={self.encoding}")
        extra = " " + " ".join(extras) if extras else ""
        return (
            f"[{action_cn}] {self.rule_id} {self.severity}: "
            f"{self.title}{loc}{extra}\n    原因: {self.reason}"
            + (f"\n    证据: {self.evidence}" if self.evidence else "")
        )


@dataclass
class Report:
    source_name: str = "<job>"
    byte_count: int = 0
    findings: List[Finding] = field(default_factory=list)
    scanned_postscript_segments: int = 0
    scanned_pjl_segments: int = 0
    decoded_payloads: int = 0

    @property
    def blocked(self) -> bool:
        return any(f.action == "block" for f in self.findings)

    @property
    def decision(self) -> str:
        return "block" if self.blocked else "allow"

    @property
    def reasons(self) -> List[str]:
        return [f"{f.rule_id}: {f.reason}" for f in self.findings if f.action == "block"]

    def block_findings(self) -> List[Finding]:
        return [f for f in self.findings if f.action == "block"]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision,
            "blocked": self.blocked,
            "source_name": self.source_name,
            "byte_count": self.byte_count,
            "scanned_postscript_segments": self.scanned_postscript_segments,
            "scanned_pjl_segments": self.scanned_pjl_segments,
            "decoded_payloads": self.decoded_payloads,
            "reasons": self.reasons,
            "findings": [f.to_dict() for f in self.findings],
        }

    def human(self) -> str:
        decision_cn = "拦截" if self.blocked else "放行"
        head = [
            f"结论: {decision_cn} {self.decision.upper()}（{len(self.block_findings())} 个阻断原因）",
            f"来源: {self.source_name}（{self.byte_count} 字节）",
        ]
        if not self.findings:
            head.append("未发现打印机存储访问操作或受支持的编码/别名字符串执行模式。")
        else:
            head.extend(f.human() for f in self.findings)
        return "\n".join(head)
