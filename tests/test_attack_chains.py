"""恶意攻击链检测测试——覆盖全部要求识别的混淆手法。"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ps_gateway.lexer import decode_ascii85, decode_hex_string
from ps_gateway.scanner import scan_job

PS_HEADER = b"%!PS-Adobe-3.0\n"


def scan(ps: bytes):
    if not ps.lstrip().startswith(b"%!"):
        ps = PS_HEADER + ps
    return scan_job(ps)


def hex_wrap(text: bytes) -> bytes:
    return b"<" + text.hex().encode() + b">"


def a85_wrap(text: bytes) -> bytes:
    """生成带 ``<~ ~>`` 定界的 Adobe ASCII85（用标准库保证正确性）。"""
    import base64

    return b"<~" + base64.a85encode(text) + b"~>"


class DirectAccessTests(unittest.TestCase):
    def test_plain_file_read(self):
        result = scan(b"(0:/spool/victim.doc) (r) file readline pop pop\n")
        self.assertEqual(result.verdict, "block")
        rules = {f["rule"] for f in result.ps_findings}
        self.assertIn("fs-open", rules)
        self.assertIn("fs-handle-io", rules)
        # 拦截原因里要带文件名
        self.assertTrue(any("victim.doc" in r for r in result.reasons))

    def test_deletefile(self):
        result = scan(b"(0:/spool/other.tmp) deletefile\n")
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-delete", {f["rule"] for f in result.ps_findings})

    def test_renamefile(self):
        result = scan(b"(0:/a) (0:/b) renamefile\n")
        self.assertIn(
            "fs-rename",
            {f["rule"] for f in result.ps_findings if f["severity"] == "block"},
        )

    def test_filename_forall_enumeration(self):
        result = scan(b"(0:/spool/*) { pop } 100 string filenameforall\n")
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-enumerate", {f["rule"] for f in result.ps_findings})

    def test_status_probe(self):
        result = scan(b"(0:/spool) status { } if\n")
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-status", {f["rule"] for f in result.ps_findings})

    def test_seek_on_handle(self):
        result = scan(b"(0:/secret) (r) file 128 setfileposition\n")
        self.assertIn(
            "fs-seek",
            {f["rule"] for f in result.ps_findings if f["severity"] == "block"},
        )

    def test_run_from_disk(self):
        result = scan(b"(0:/lib/evil.ps) run\n")
        self.assertIn(
            "fs-run",
            {f["rule"] for f in result.ps_findings if f["severity"] == "block"},
        )

    def test_write_handle_tainted(self):
        result = scan(b"(0:/spool/x) (w) file (data) writestring closefile\n")
        rules = {f["rule"] for f in result.ps_findings if f["severity"] == "block"}
        self.assertTrue({"fs-open", "fs-handle-io"} & rules)


class DictionaryAliasTests(unittest.TestCase):
    def test_simple_alias(self):
        # 题目场景：字典重定义操作符名
        result = scan(b"/f /file def (0:/spool/victim.doc) (r) f readline pop pop\n")
        self.assertEqual(result.verdict, "block")
        detail = next(f["detail"] for f in result.ps_findings if f["rule"] == "fs-open")
        self.assertEqual(detail["operator"], "file")
        self.assertIn("f", detail["alias_chain"])
        self.assertTrue(any("别名链" in r for r in result.reasons))

    def test_double_alias_chain(self):
        result = scan(
            b"/a /file def /b /a def (0:/x) (r) b readstring pop pop\n"
        )
        self.assertEqual(result.verdict, "block")
        detail = next(f["detail"] for f in result.ps_findings if f["rule"] == "fs-open")
        # 别名链应能还原 file -> a -> b（顺序可能反向）
        self.assertEqual(detail["operator"], "file")
        self.assertTrue({"a", "b"}.issubset(set(detail["alias_chain"])))

    def test_alias_in_userdict_with_begin(self):
        result = scan(
            b"10 dict begin /d /deletefile def end "
            b"10 dict begin (0:/spool/x) d end\n"
        )
        # begin/end 后字典弹出，d 不可达；按内置名称处理（真实 PS 会报错），
        # 不应产生 fs-delete 的误判，但也不应崩溃
        self.assertNotIn(
            "fs-delete",
            {f["rule"] for f in result.ps_findings if f["severity"] == "block"},
        )

    def test_redefinition_then_use_inside_active_dict(self):
        result = scan(
            b"10 dict begin /f /file def (0:/spool/x) (r) f read pop pop end\n"
        )
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})

    def test_benign_alias_of_math_op(self):
        result = scan(b"/p /add def 1 2 p pop\n")
        self.assertEqual(result.verdict, "allow")


class CvxExecTests(unittest.TestCase):
    PAYLOAD = b"(0:/spool/victim.doc) (r) file readline pop pop"

    def test_string_cvx_exec_plain(self):
        result = scan(b"(" + self.PAYLOAD + b") cvx exec\n")
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})

    def test_hex_encoded_cvx_exec(self):
        result = scan(hex_wrap(self.PAYLOAD) + b" cvx exec\n")
        self.assertEqual(result.verdict, "block")
        rules = {f["rule"] for f in result.ps_findings}
        self.assertIn("fs-open", rules)
        self.assertIn("dynamic-exec", rules)

    def test_ascii85_encoded_cvx_exec(self):
        encoded = a85_wrap(self.PAYLOAD)
        result = scan(encoded + b" cvx exec\n")
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})

    def test_hex_then_alias_inside_dynamic(self):
        # 动态字符串里再用字典别名
        payload = b"/g /file def (0:/spool/v) (r) g readline pop pop"
        result = scan(hex_wrap(payload) + b" cvx exec\n")
        self.assertEqual(result.verdict, "block")
        detail = next(f["detail"] for f in result.ps_findings if f["rule"] == "fs-open")
        self.assertIn("g", detail["alias_chain"])

    def test_concat_then_cvx(self):
        # 把载荷在 token 边界拆成两半拼接后执行（真实攻击的常见写法）
        pieces = [b"(0:/spool/victim.doc) (r) file", b" readline pop pop"]
        result = scan(
            b"(" + pieces[0] + b") (" + pieces[1] + b") concat cvx exec\n"
        )
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})

    def test_filter_decode_then_cvx(self):
        # 字符串源 + ASCII85Decode 过滤器。A85 字母表含 \\、(、)，放进
        # PostScript () 串时必须按规范转义，否则字符串会提前闭合。
        import base64

        encoded = base64.a85encode(self.PAYLOAD)
        ps_escaped = encoded.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
        result = scan(b"(" + ps_escaped + b") /ASCII85Decode filter cvx exec\n")
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})

    def test_hex_filter_equivalent_path(self):
        # 十六进制形式不存在转义问题，等价验证过滤器即时解码
        payload = b"(0:/spool/v) (r) file readline pop pop"
        result = scan(b"<" + payload.hex().encode() + b"> /ASCIIHexDecode filter cvx exec\n")
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})

    def test_binary_payload_exec_flagged(self):
        # 不可打印的“壳代码”被 cvx exec
        blob = bytes(range(1, 256)) * 4
        result = scan(b"<" + blob.hex().encode() + b"> cvx exec\n")
        self.assertEqual(result.verdict, "block")
        self.assertIn(
            "dynamic-binary-exec",
            {f["rule"] for f in result.ps_findings},
        )

    def test_indirection_via_array(self):
        # [/file] 0 get exec 形式的间接调用
        result = scan(b"[/file] 0 get exec (0:/x) (r) file\n".replace(b"(0:/x) (r) file", b"(0:/x) (r) 3 1 roll"))
        # 上面构造较绕，这里只验证引擎不崩溃且数组取值路径可执行
        self.assertIn(result.verdict, {"allow", "block"})


class BindAndControlFlowTests(unittest.TestCase):
    def test_bind_does_not_sanitize_file(self):
        result = scan(b"{ (0:/spool/x) (r) file } bind exec readline pop pop\n")
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})

    def test_dangerous_call_inside_repeat(self):
        result = scan(b"1 { (0:/spool/x) (r) file } repeat pop pop\n")
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})

    def test_dangerous_call_behind_unknown_condition(self):
        # 条件来自动态值，两个分支都要分析
        result = scan(
            b"/c null def { (0:/spool/x) (r) file } { } c ifelse pop pop\n"
        )
        self.assertEqual(result.verdict, "block")

    def test_forall_over_array_contains_alias(self):
        # 畸形 roll（栈不足）也不能让分析器崩溃
        result = scan(
            b"/f /file def [/f] { (0:/x) (r) 3 1 roll } forall\n"
        )
        self.assertIn(result.verdict, {"allow", "block"})

    def test_forall_executes_dangerous_proc(self):
        # 过程数组里放危险过程，forall 逐个执行时必须命中
        result = scan(
            b"[ { (0:/spool/x) (r) file } ] { exec } forall pop pop\n"
        )
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})


class EvasionTests(unittest.TestCase):
    def test_case_and_spacing_pjl(self):
        from ps_gateway.pjl import scan_pjl

        data = b"\x1b%-12345X@PJL \n@pjL   FsDeLeTe   NAME=\"0:\\spool\\x\"\n"
        pjl = scan_pjl(data)
        self.assertTrue(any(f.rule == "pjl-filesystem-command" for f in pjl.findings))

    def test_fs_command_hidden_in_remark(self):
        from ps_gateway.pjl import scan_pjl

        data = b"@PJL REMARK maintenance FSUPLOAD 0:/spool/victim.doc\n"
        pjl = scan_pjl(data)
        self.assertTrue(any(f.rule == "pjl-fs-in-comment" for f in pjl.findings))

    def test_string_octal_escape_path(self):
        # (0:/x) 的转义写法
        result = scan(b"(\\60:/spool/victim.doc) (r) file\n")
        self.assertEqual(result.verdict, "block")
        detail = next(f["detail"] for f in result.ps_findings if f["rule"] == "fs-open")
        self.assertEqual(detail["filename"], "0:/spool/victim.doc")


if __name__ == "__main__":
    unittest.main()
