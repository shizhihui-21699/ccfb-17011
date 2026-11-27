"""词法分析与编码解码测试。"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ps_gateway.lexer import (
    Lexer,
    decode_ascii85,
    decode_hex_string,
    mask_eexec,
    tokenize_postscript,
)


class DecodeTests(unittest.TestCase):
    def test_hex_basic(self):
        self.assertEqual(decode_hex_string(b"48656c6c6f"), b"Hello")

    def test_hex_whitespace_and_odd_nibble(self):
        # 含空白；整体 nibble 数为奇数时末尾补 0：48 65 6c 6c 6 -> "Hell`"
        self.assertEqual(decode_hex_string(b"48 65 6c\n6c 6"), b"Hell`")

    def test_hex_garbage_tolerated(self):
        # 非法字符按 0 处理，不抛异常
        out = decode_hex_string(b"4z")
        self.assertEqual(out, bytes([0x40]))

    def test_ascii85_hello(self):
        # "Hello "（6 字节）的标准 ASCII85 编码，结果与 base64.a85decode 一致
        self.assertEqual(decode_ascii85(b"87cURD]i"), b"Hello ")

    def test_ascii85_zero_shorthand(self):
        self.assertEqual(decode_ascii85(b"zz"), b"\x00" * 8)

    def test_ascii85_partial_group(self):
        # 尾组：3 个编码字符还原 2 个字节
        out = decode_ascii85(b"D]i")
        self.assertEqual(out, b"o ")

    def test_ascii85_matches_stdlib(self):
        import base64

        for text in [b"f", b"file", b"(0:/spool/x) (r) file", b"A" * 13]:
            encoded = base64.a85encode(text)
            self.assertEqual(decode_ascii85(encoded), text)

    def test_ascii85_whitespace_ignored(self):
        self.assertEqual(decode_ascii85(b"87c\nURD]i "), b"Hello ")


class LexerTests(unittest.TestCase):
    def test_names_and_literals(self):
        tokens = Lexer(b"file /foo 123 -1.5 true false null").tokenize()
        kinds = [t.kind for t in tokens]
        self.assertEqual(
            kinds, ["name", "litname", "number", "number", "bool", "bool", "null"]
        )
        self.assertEqual(tokens[1].value, "foo")

    def test_radix_number(self):
        tokens = Lexer(b"16#FF 8#17").tokenize()
        self.assertEqual(tokens[0].value, 255.0)
        self.assertEqual(tokens[1].value, 15.0)

    def test_paren_string_escapes(self):
        tokens = Lexer(br"(line1\nline2 \101 \\ end)").tokenize()
        self.assertEqual(tokens[0].kind, "string")
        self.assertEqual(tokens[0].value.content, b"line1\nline2 A \\ end")

    def test_nested_paren_string(self):
        tokens = Lexer(b"(a (nested) b)").tokenize()
        self.assertEqual(tokens[0].value.content, b"a (nested) b")

    def test_hex_string_token_decoded(self):
        tokens = Lexer(b"<66696c65>").tokenize()
        self.assertEqual(tokens[0].value.content, b"file")
        self.assertTrue(tokens[0].value.synthesized)
        self.assertEqual(tokens[0].value.origin, "hex")

    def test_ascii85_token_decoded(self):
        tokens = Lexer(b"<~87cURD]i~>").tokenize()
        self.assertEqual(tokens[0].value.content, b"Hello ")
        self.assertEqual(tokens[0].value.origin, "ascii85")

    def test_proc_nesting(self):
        tokens = Lexer(b"{ dup 2 mul { 1 add } if }").tokenize()
        self.assertEqual(tokens[0].kind, "proc")
        inner = [t for t in tokens[0].value if t.kind == "proc"]
        self.assertEqual(len(inner), 1)

    def test_array_and_dict(self):
        tokens = Lexer(b"[1 2 3] << /a 1 >>").tokenize()
        kinds = [t.kind for t in tokens]
        self.assertEqual(kinds, ["mark", "number", "number", "number", "array_end",
                                  "dict_start", "litname", "number", "dict_end"])

    def test_comments_skipped(self):
        tokens = Lexer(b"file % this is a comment\n deletefile").tokenize()
        self.assertEqual([t.value for t in tokens if t.kind == "name"], ["file", "deletefile"])

    def test_dsc_comment_safe(self):
        tokens = Lexer(b"%!PS-Adobe-3.0\n%%Title: x\n1 2 moveto").tokenize()
        self.assertEqual(tokens[0].kind, "number")

    def test_unclosed_string_does_not_hang(self):
        tokens = Lexer(b"(unterminated").tokenize()
        self.assertEqual(tokens[0].value.content, b"unterminated")

    def test_binary_resync(self):
        data = b"1 2 moveto\n" + bytes(range(128, 256)) * 4 + b"\n%!resync\n3 4 lineto"
        lex = Lexer(data)
        tokens = lex.tokenize()
        # 二进制跳过后仍能解析出 resync 后的绘图操作
        names = [t.value for t in tokens if t.kind == "name"]
        self.assertIn("lineto", names)
        self.assertGreater(lex.binary_skipped, 0)


class EexecTests(unittest.TestCase):
    def test_eexec_body_masked(self):
        data = (
            b"%!PS\n/Font 1 dict dup begin\n"
            b"currentfile eexec\n"
            + bytes((i * 37 + 11) & 0xFF for i in range(512))
            + b"\ncleartomark\n"
            b"showpage\n"
        )
        masked, regions = mask_eexec(data)
        self.assertEqual(len(regions), 1)
        start, end = regions[0]
        # 掩码区域内只剩空白与换行
        self.assertTrue(all(ch in b" \t\r\n" for ch in masked[start:end]))
        # 掩码后仍能解析到 cleartomark 与 showpage
        tokens = Lexer(masked).tokenize()
        names = [t.value for t in tokens if t.kind == "name"]
        self.assertIn("showpage", names)
        self.assertIn("cleartomark", names)

    def test_eexec_word_boundary(self):
        # eexec 作为另一个单词的一部分时不能误判
        data = b"/myeexecproc 1 def\n"
        masked, regions = mask_eexec(data)
        self.assertEqual(regions, [])


if __name__ == "__main__":
    unittest.main()
