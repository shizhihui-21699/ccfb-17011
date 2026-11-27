"""命令行入口：``python -m ps_gateway <作业文件> [--json] [--policy ...]``。

退出码：
    0 = 放行；1 = 拦截；2 = 用法/读取错误。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Sequence

# 支持以 `python -I .../cli.py job` 方式直接运行（隔离模式下无 site/cwd 路径）
if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ps_gateway.engine import Policy
from ps_gateway.scanner import scan_job


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ps_gateway",
        description="打印作业预检网关：拦截 PJL/PostScript 中访问设备存储的作业",
    )
    parser.add_argument("job", nargs="?", help="作业文件路径；省略则从标准输入读取")
    parser.add_argument("--json", action="store_true", help="以 JSON 输出完整结果")
    parser.add_argument(
        "--allow-suspicious",
        action="store_true",
        help="suspicious 级别仅告警不拦截（默认 fail-closed 拦截）",
    )
    parser.add_argument("--max-steps", type=int, default=5_000_000, help="符号执行步数上限")
    parser.add_argument("--max-loops", type=int, default=2_000, help="单循环展开上限")
    parser.add_argument(
        "--allow-server-control",
        action="store_true",
        help="放行 startjob/exitserver 等服务器控制操作",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.job:
        try:
            with open(args.job, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            print(f"读取作业失败: {exc}", file=sys.stderr)
            return 2
    else:
        data = sys.stdin.buffer.read()

    policy = Policy(
        max_steps=args.max_steps,
        max_loop_iterations=args.max_loops,
        block_server_control=not args.allow_server_control,
    )
    result = scan_job(data, policy, block_on_suspicious=not args.allow_suspicious)

    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(f"判定: {result.verdict.upper()}  作业类型: {result.job_kind}")
        print(f"耗时: {result.elapsed_ms} ms  大小: {result.stats.get('size_bytes', 0)} 字节")
        for reason in result.reasons:
            print(f"  - {reason}")

    return 0 if result.verdict == "allow" else 1


if __name__ == "__main__":
    raise SystemExit(main())
