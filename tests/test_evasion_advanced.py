"""对抗性绕过测试：多层嵌套、不常见编码与字典手法。"""

import base64
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ps_gateway.scanner import scan_job

HEADER = b"%!PS-Adobe-3.0\n"


def block(ps: bytes):
    return scan_job(HEADER + ps)


class NestedObfuscationTests(unittest.TestCase):
    def test_hex_of_a85_double_layer(self):
        # 外层 hex，解出的内容本身又是一层 a85 包裹的载荷
        payload = b"(0:/secret) (r) file readline pop pop"
        inner = b"<~" + base64.a85encode(payload) + b"~> cvx exec"
        outer = b"<" + inner.hex().encode() + b"> cvx exec"
        result = block(outer)
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})

    def test_alias_defined_inside_nested_exec(self):
        # 别名定义藏在动态执行的字符串里，外层再使用
        payload = b"/k /deletefile def (0:/spool/x) k"
        result = block(b"<" + payload.hex().encode() + b"> cvx exec\n")
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-delete", {f["rule"] for f in result.ps_findings})

    def test_indirect_name_via_cvn(self):
        # 把操作符名字符串经 cvn 转成名称再执行
        result = block(b"(file) cvn dup /q exch def (0:/x) (r) q\n")
        # q 绑定到 file 名称对象，执行应命中
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})

    def test_string_built_char_by_char(self):
        # 用 put 逐字节构造文件名字符串
        result = block(
            b"8 string dup 0 48 put dup 1 58 put dup 2 47 put "
            b"dup 3 120 put (r) file\n"
        )
        # 字符串被 put 标记为 mutated，内容不可信；file 仍应被拦截
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})

    def test_danger_in_repeat_with_dynamic_count(self):
        # 循环次数动态未知时按上限过近似，危险操作仍要命中
        result = block(b"/n null def n { (0:/x) (r) file } repeat pop pop\n")
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})

    def test_proc_in_array_executed_via_for(self):
        result = block(
            b"0 1 2 { (0:/spool/enum) status pop } for\n"
        )
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-status", {f["rule"] for f in result.ps_findings})


class DictionaryTrickTests(unittest.TestCase):
    def test_begin_dict_shadowing_builtin(self):
        # 在新字典里直接把 file 重定义成危险实现后立即使用
        result = block(
            b"5 dict begin /file /file def (0:/x) (r) file readline pop pop end\n"
        )
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})

    def test_dict_put_then_name_exec(self):
        # 用 put（而非 def）往字典塞别名
        result = block(
            b"5 dict dup begin /g /file put (0:/x) (r) g readline pop pop end\n"
        )
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})

    def test_benign_dict_operations_allowed(self):
        result = block(
            b"5 dict dup begin /a 1 def /b 2 def a b add end pop\n"
        )
        self.assertEqual(result.verdict, "allow", msg=str(result.reasons))


class HandleTaintTests(unittest.TestCase):
    def test_filter_wrapping_tainted_handle_blocked(self):
        # 在 file 句柄上套过滤器 = 间接读取设备文件
        result = block(
            b"(0:/spool/victim) (r) file /FlateDecode filter pop\n"
        )
        rules = {f["rule"] for f in result.ps_findings if f["severity"] == "block"}
        self.assertIn("fs-handle-filter", rules)

    def test_currentfile_handle_is_clean(self):
        # currentfile 是字体加载的正常手法，不得污染
        result = block(
            b"currentfile /ASCIIHexDecode filter /FlateDecode filter pop\n"
        )
        self.assertEqual(result.verdict, "allow", msg=str(result.reasons))

    def test_executing_tainted_handle_blocked(self):
        result = block(b"(0:/boot.ps) run\n")
        rules = {f["rule"] for f in result.ps_findings if f["severity"] == "block"}
        self.assertTrue({"fs-run", "fs-exec-handle"} & rules)


class EvasionVariantsTests(unittest.TestCase):
    def test_whitespace_padding_in_hex(self):
        result = block(b"<28 30 3a 2f 78 29 20 28 72 29 20 66 69 6c 65> cvx exec\n")
        self.assertEqual(result.verdict, "block")
        self.assertIn("fs-open", {f["rule"] for f in result.ps_findings})

    def test_mixed_case_pjl_fs(self):
        from ps_gateway.pjl import scan_pjl

        data = b'@PJL fSdOwNlOaD NAME="0:\\x" SIZE=10\n'
        res = scan_pjl(data)
        self.assertTrue(any(f.rule == "pjl-filesystem-command" for f in res.findings))

    def test_pjl_set_with_disk_path(self):
        from ps_gateway.pjl import scan_pjl

        data = b'@PJL SET RDYMSG="0:\\spool\\victim.doc"\n'
        res = scan_pjl(data)
        self.assertTrue(res.findings)
        self.assertEqual(res.findings[0].severity, "block")

    def test_benign_pjl_enter_language(self):
        from ps_gateway.pjl import scan_pjl

        data = b"@PJL ENTER LANGUAGE=POSTSCRIPT\n@PJL RESET\n"
        self.assertEqual(scan_pjl(data).findings, [])


if __name__ == "__main__":
    unittest.main()
