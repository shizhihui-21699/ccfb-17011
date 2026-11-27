"""作业预检编排：PJL 段 + PostScript 段的一体化扫描。"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass
from typing import Any, Optional

from .engine import Finding, Policy, analyze_tokens
from .lexer import tokenize_postscript
from .pjl import UEL, scan_pjl

#: 触发拦截的严重级别
BLOCK_LEVELS = frozenset({"block"})
#: 可疑级别默认也拦截（可由 Policy 放宽）
SUSPICIOUS_BLOCKS_DEFAULT = True


@dataclass
class ScanResult:
    verdict: str  # allow / block
    reasons: list[str]
    job_kind: str  # postscript / pcl / pdf / unknown
    pjl_findings: list[dict[str, Any]]
    ps_findings: list[dict[str, Any]]
    stats: dict[str, Any]
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _detect_job_kind(data: bytes, pjl_present: bool) -> str:
    head = data.lstrip()
    if head.startswith(UEL):
        head = head[len(UEL) :].lstrip()
    if head.startswith(b"%!PS") or head.startswith(b"%!ps"):
        return "postscript"
    if head[:4] == b"\x1b%-1" or head.startswith(b"\x1bE"):
        return "pcl"
    if head.startswith(b"%PDF"):
        return "pdf"
    # PJL 通常用 ENTER LANGUAGE = POSTSCRIPT 声明
    upper = head[:4096].upper()
    if b"POSTSCRIPT" in upper:
        return "postscript"
    if b"PCL" in upper or b"HPGL" in upper:
        return "pcl"
    # 含 PostScript DSC 注释也按 PS 处理
    if b"%%" in head[:2048]:
        return "postscript"
    return "unknown"


def scan_job(
    data: bytes,
    policy: Optional[Policy] = None,
    *,
    block_on_suspicious: bool = SUSPICIOUS_BLOCKS_DEFAULT,
) -> ScanResult:
    """对一个完整打印作业做预检。

    参数
    ----
    data:
        作业原始字节。
    policy:
        符号执行策略，``None`` 取默认策略。
    block_on_suspicious:
        ``suspicious`` 级别发现是否按拦截处理（默认拦截，fail-closed）。
    """
    policy = policy or Policy()
    started = time.perf_counter()

    # 1) PJL 段
    pjl_result = scan_pjl(data)

    # 2) 确定有效载荷并识别作业类型
    payload_offset = pjl_result.payload_offset or pjl_result.pjl_end_offset
    payload = data[payload_offset:]
    # 跳过载荷开头可能残留的 UEL
    if payload.startswith(UEL):
        payload = payload[len(UEL) :]
    job_kind = _detect_job_kind(payload, pjl_result.saw_pjl)

    ps_findings: list[Finding] = []
    stats: dict[str, Any] = {
        "size_bytes": len(data),
        "pjl_lines": len(pjl_result.pjl_lines),
        "payload_offset": payload_offset,
    }

    # 3) PostScript 符号执行
    if job_kind == "postscript":
        try:
            tokens, lex_stats = tokenize_postscript(payload)
            engine = analyze_tokens(tokens, policy)
            ps_findings = engine.findings
            stats.update(lex_stats)
            stats["exec_steps"] = engine.steps
            stats["loop_iterations"] = engine.loop_iterations
        except RecursionError:
            ps_findings.append(
                Finding(
                    severity="block" if policy.fail_closed_on_limit else "suspicious",
                    rule="analysis-overflow",
                    message="作业嵌套结构过深导致分析器递归溢出，按 fail-closed 处理",
                )
            )
            stats.update(token_count=0, binary_skipped=0)
    elif job_kind == "unknown":
        ps_findings.append(
            Finding(
                severity="suspicious",
                rule="unknown-job-format",
                message="无法识别的作业格式（既不是 PJL/PostScript 声明，也没有 DSC 头）",
            )
        )

    # 4) 汇总判定
    all_findings: list[dict[str, Any]] = []
    reasons: list[str] = []
    blocked = False

    for f in pjl_result.findings:
        all_findings.append(
            {
                "layer": "pjl",
                "severity": f.severity,
                "rule": f.rule,
                "message": f.message,
                "line": f.line,
                "offset": f.offset,
                "detail": f.detail,
            }
        )
        if f.severity in BLOCK_LEVELS:
            blocked = True
        reasons.append(f"[PJL:{f.rule}] {f.message}")

    for f in ps_findings:
        all_findings.append(
            {
                "layer": "postscript",
                "severity": f.severity,
                "rule": f.rule,
                "message": f.message,
                "line": f.line,
                "offset": f.offset,
                "detail": f.detail,
            }
        )
        if f.severity in BLOCK_LEVELS:
            blocked = True
        elif f.severity == "suspicious" and block_on_suspicious:
            blocked = True
        if f.severity in ("block", "suspicious"):
            reasons.append(f"[PS:{f.rule}] {f.message}")

    elapsed_ms = (time.perf_counter() - started) * 1000.0
    stats["elapsed_ms"] = round(elapsed_ms, 2)

    verdict = "block" if blocked else "allow"
    if verdict == "allow":
        reasons = ["作业未包含设备存储访问或可疑动态执行，放行"]

    return ScanResult(
        verdict=verdict,
        reasons=reasons,
        job_kind=job_kind,
        pjl_findings=[d for d in all_findings if d["layer"] == "pjl"],
        ps_findings=[d for d in all_findings if d["layer"] == "postscript"],
        stats=stats,
        elapsed_ms=round(elapsed_ms, 2),
    )
