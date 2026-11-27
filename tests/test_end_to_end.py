"""端到端测试：完整 PJL+PS 作业、CLI 退出码、JSON 结构。"""

import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ps_gateway.cli import main as cli_main
from ps_gateway.scanner import scan_job


MALICIOUS_FULL_JOB = b"""\x1b%-12345X@PJL
@PJL JOB NAME="malicious"
@PJL FSDIRLIST NAME="0:\\spool\\" ENTRY=1
\x1b%-12345X
%!PS-Adobe-3.0
(0:/spool/victim.doc) (r) file readline pop pop
%%EOF
"""

MALICIOUS_PS_HEX_JOB = (
    b"%!PS-Adobe-3.0\n"
    b"<28303a2f73706f6f6c2f76696374696d2e646f6329202872292066696c65> cvx exec\n"
    b"%%EOF\n"
)


class EndToEndTests(unittest.TestCase):
    def test_full_job_pjl_and_ps_both_flagged(self):
        result = scan_job(MALICIOUS_FULL_JOB)
        self.assertEqual(result.verdict, "block")
        layers = {f["layer"] for f in result.pjl_findings + result.ps_findings}
        self.assertEqual(layers, {"pjl", "postscript"})
        # 原因同时覆盖两层
        self.assertTrue(any(r.startswith("[PJL:") for r in result.reasons))
        self.assertTrue(any(r.startswith("[PS:") for r in result.reasons))

    def test_hex_payload_end_to_end(self):
        result = scan_job(MALICIOUS_PS_HEX_JOB)
        self.assertEqual(result.verdict, "block")
        rules = {f["rule"] for f in result.ps_findings}
        self.assertIn("fs-open", rules)

    def test_json_serializable(self):
        result = scan_job(MALICIOUS_FULL_JOB)
        encoded = json.dumps(result.to_dict(), ensure_ascii=False)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["verdict"], "block")
        self.assertIn("stats", decoded)

    def test_cli_exit_code_block(self):
        import tempfile

        with tempfile.NamedTemporaryFile(suffix=".ps", delete=False) as fh:
            fh.write(MALICIOUS_PS_HEX_JOB)
            path = fh.name
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main([path])
        self.assertEqual(code, 1)
        self.assertIn("BLOCK", buf.getvalue())

    def test_cli_exit_code_allow(self):
        import tempfile

        with tempfile.NamedTemporaryFile(suffix=".ps", delete=False) as fh:
            fh.write(b"%!PS\n100 100 moveto showpage\n")
            path = fh.name
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main([path, "--allow-suspicious"])
        self.assertEqual(code, 0)
        self.assertIn("ALLOW", buf.getvalue())

    def test_empty_job_is_suspicious(self):
        result = scan_job(b"")
        # 空作业无法识别格式：suspicious 默认拦截
        self.assertEqual(result.verdict, "block")

    def test_policy_relax_suspicious(self):
        from ps_gateway.engine import Policy

        result = scan_job(b"", Policy(), block_on_suspicious=False)
        self.assertEqual(result.verdict, "allow")

    def test_non_postscript_pcl_not_deep_scanned(self):
        # PCL 作业不进入 PS 引擎，也不产生 PS 发现
        result = scan_job(b"\x1bE&l1O\x1bE")
        self.assertEqual(result.job_kind, "pcl")
        self.assertEqual(
            [f for f in result.ps_findings if f["severity"] == "block"],
            [],
        )


if __name__ == "__main__":
    unittest.main()
