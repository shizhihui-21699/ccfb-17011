"""正常作业放行测试：CAD 大矢量图、嵌入字体、过滤器字体流都不得误报。"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ps_gateway.scanner import scan_job


def build_cad_job(paths: int = 2000, points_per_path: int = 200) -> bytes:
    """生成模拟 CAD 软件输出的超大矢量作业（仅绘图操作符）。"""
    out = [
        b"%!PS-Adobe-3.0",
        b"%%Title: CAD drawing export",
        b"%%BoundingBox: 0 0 842 595",
        b"%%Pages: 1",
        b"%%EndComments",
        b"1 setlinewidth 0.2 setgray",
        b"/drawpath {",
        b"  newpath moveto",
        b"  { lineto } bind repeat",
        b"  stroke",
        b"} def",
    ]
    for p in range(paths):
        out.append(f"newpath {p % 100} {p % 50} moveto".encode())
        for i in range(points_per_path):
            x = (p * 7 + i * 3) % 842
            y = (p * 11 + i * 5) % 595
            out.append(f"{x} {y} lineto".encode())
        out.append(b"stroke")
        if p % 500 == 0:
            out.append(b"showpage")
    out.extend([b"showpage", b"%%EOF"])
    return b"\n".join(out)


FONT_PROGRAM_TEMPLATE = b"""%!PS-Adobe-3.0
%%Title: document with embedded Type1 font
%%Pages: 1
%%EndComments
%%BeginFont: F1
/FontType1 1 dict dup begin
  /FontName /F1 def
  /FontType 1 def
  /FontMatrix [0.001 0 0 0.001 0 0] def
  /FontBBox {-100 -200 1000 900} def
  /Encoding StandardEncoding def
  /PaintType 0 def
  /Private 2 dict dup begin
    /BlueValues [] def
    /password 5839 def
  currentfile eexec
%(eexec_blob)s
cleartomark
end
end definefont pop
%%EndFont
%%BeginSetup
/F1 12 selectfont
%%EndSetup
%%Page: 1 1
100 700 moveto
(Design institute drawing title) show
0.5 setgray
2 setlinewidth
100 100 moveto 700 100 lineto 700 500 lineto closepath stroke
showpage
%%EOF
"""


def build_font_job() -> bytes:
    # 模拟 eexec 加密体（不可打印二进制）
    blob = bytes((i * 131 + 17) & 0xFF for i in range(2048))
    return FONT_PROGRAM_TEMPLATE.replace(b"%(eexec_blob)s", blob)


ASCII85_FONT_JOB = b"""%!PS-Adobe-3.0
%%Title: ASCII85 encoded embedded font program
/F1 1 dict dup begin
  /FontName /F1 def
  /FontType 1 def
end
currentfile /ASCII85Decode filter /exec filter cvx exec
<~
87cURD]j7EW;gH87cURD]j7EW;gH
~>
%%EndSetup
100 700 moveto (normal text) show
showpage
%%EOF
"""


class BenignCADTests(unittest.TestCase):
    def test_large_vector_job_allowed(self):
        job = build_cad_job()
        self.assertGreater(len(job), 500_000)  # 确认确实是“超大”作业
        result = scan_job(job)
        self.assertEqual(
            result.verdict,
            "allow",
            msg=f"CAD 作业被误报: {result.reasons}",
        )
        # 性能：50 万字节级作业应在秒级完成
        self.assertLess(result.elapsed_ms, 5000)

    def test_graphics_state_operators_not_flagged(self):
        job = (
            b"%!PS\n"
            b"1 0 0 setrgbcolor 0.8 setgray [4 2] 0 setdash\n"
            b"gsave 100 100 translate 0.5 setlinewidth\n"
            b"newpath 0 0 moveto 50 50 lineto curveto stroke grestore\n"
            b"<< /PageSize [595 842] >> setpagedevice\n"
            b"showpage\n"
        )
        result = scan_job(job)
        self.assertEqual(result.verdict, "allow", msg=str(result.reasons))

    def test_string_handling_without_fs_is_fine(self):
        job = (
            b"%!PS\n"
            b"/s (Hello World) def s length pop s 0 5 getinterval pop\n"
            b"(Hello) (World) concat pop (abc) (b) search { pop pop pop } if\n"
            b"10 string 0 65 put pop cvx pop\n"
        )
        result = scan_job(job)
        self.assertEqual(result.verdict, "allow", msg=str(result.reasons))


class BenignFontTests(unittest.TestCase):
    def test_embedded_type1_font_allowed(self):
        result = scan_job(build_font_job())
        self.assertEqual(
            result.verdict,
            "allow",
            msg=f"嵌入字体作业被误报: {result.reasons}",
        )
        # eexec 段应被识别并掩码
        self.assertTrue(result.stats.get("eexec_regions"))

    def test_currentfile_filter_allowed(self):
        # 正常字体加载：currentfile + 过滤器，不能误判成文件读取
        job = (
            b"%!PS\n"
            b"currentfile /ASCII85Decode filter /FlateDecode filter cvx exec\n"
            b"<~abc~> showpage\n"
        )
        result = scan_job(job)
        self.assertEqual(result.verdict, "allow", msg=str(result.reasons))

    def test_findfont_definefont_allowed(self):
        job = (
            b"%!PS\n"
            b"/Helvetica findfont 12 scalefont setfont\n"
            b"100 100 moveto (text) show showpage\n"
        )
        result = scan_job(job)
        self.assertEqual(result.verdict, "allow", msg=str(result.reasons))


class PJLBenignTests(unittest.TestCase):
    def test_standard_pjl_preamble_allowed(self):
        job = (
            b"\x1b%-12345X@PJL\n"
            b"@PJL JOB NAME=\"drawing.dwg\"\n"
            b"@PJL SET COPIES=2\n"
            b"@PJL ENTER LANGUAGE=POSTSCRIPT\n"
            b"\x1b%-12345X"
            + build_cad_job(paths=50, points_per_path=50)
        )
        result = scan_job(job)
        self.assertEqual(result.job_kind, "postscript")
        self.assertEqual(result.verdict, "allow", msg=str(result.reasons))
        # 独立 @PJL 空行 + JOB + SET + ENTER 共 4 行 PJL
        self.assertEqual(result.stats["pjl_lines"], 4)

    def test_info_id_allowed_but_info_filesys_blocked(self):
        from ps_gateway.pjl import scan_pjl

        ok = scan_pjl(b"@PJL INFO ID\n@PJL INFO STATUS\n")
        self.assertEqual(ok.findings, [])
        bad = scan_pjl(b"@PJL INFO FILESYS\n")
        self.assertEqual(bad.findings[0].rule, "pjl-info-filesystem")


if __name__ == "__main__":
    unittest.main()
