from __future__ import annotations

import base64
import json
import os
import random
import tempfile
import time
import unittest
from pathlib import Path

from printgateway import Options, preflight_bytes, preflight_path
from printgateway.cli import main


UEL = b"\x1b%-12345X"


def a85_wrap(data: bytes) -> bytes:
    return b"<~" + base64.a85encode(data, wrapcol=0) + b"~>"


def rule_ids(report, blocking_only: bool = True):
    findings = report.block_findings() if blocking_only else report.findings
    return [f.rule_id for f in findings]


class DirectPostScriptTests(unittest.TestCase):
    def test_file_op_and_path_are_reported(self):
        r = preflight_bytes(b"%!PS\n(0:/users/123/cache.ps) (r+) file\n")
        self.assertEqual(r.decision, "block")
        f = r.block_findings()[0]
        self.assertEqual(f.rule_id, "PS_FILE_OPEN")
        self.assertIn("cache.ps", f.target)
        self.assertIn("file 操作符", f.reason)

    def test_deletefile(self):
        r = preflight_bytes(b"%!PS\n(0:/other-job.ps) deletefile\n")
        self.assertIn("PS_FILE_DELETE", rule_ids(r))
        self.assertIn("other-job.ps", r.block_findings()[0].target)

    def test_filenameforall_enumeration(self):
        r = preflight_bytes(b'%!PS\n(0:*.ps) { == } 1024 string filenameforall\n')
        self.assertIn("PS_FILE_ENUM", rule_ids(r))
        self.assertIn("0:*.ps", r.block_findings()[0].target)

    def test_other_storage_operators(self):
        for op, rule in [
            (b"renamefile", "PS_FILE_RENAME"),
            (b"status", "PS_FILE_STATUS"),
            (b"run", "PS_FILE_RUN"),
        ]:
            if op == b"renamefile":
                job = b"%!PS\n(a) (b) renamefile\n"
            else:
                job = b"%!PS\n(0:/x) " + op + b"\n"
            with self.subTest(op=op):
                self.assertIn(rule, rule_ids(preflight_bytes(job)))

    def test_currentfile_and_font_operators_are_not_file_rule(self):
        job = (
            b"%!PS\n"
            b"/FontFile2 10 dict def\n"
            b"currentfile /ASCII85Decode filter\n"
            b"/Helvetica findfont 12 scalefont setfont\n"
            b"(file deletefile filenameforall in visible string) show\n"
        )
        r = preflight_bytes(job)
        self.assertEqual(r.decision, "allow", r.human())


class ObfuscationTests(unittest.TestCase):
    def test_hex_encoded_name(self):
        r = preflight_bytes(b"%!PS\n<64656c65746566696c65> cvn cvx exec\n")
        self.assertIn("PS_FILE_DELETE", rule_ids(r))

    def test_hex_encoded_program(self):
        body = b"(0:/secret/cache.ps) (r) file\n"
        hex_body = body.hex().encode()
        r = preflight_bytes(b"%!PS\n<" + hex_body + b"> cvx exec\n")
        ids = rule_ids(r)
        self.assertIn("PS_FILE_OPEN", ids)
        self.assertTrue(any(f.layer >= 1 for f in r.block_findings()))

    def test_ascii85_encoded_name_and_program(self):
        r1 = preflight_bytes(b"%!PS\n" + a85_wrap(b"deletefile") + b" cvn cvx exec\n")
        self.assertIn("PS_FILE_DELETE", rule_ids(r1))

        body = b"(0:/listed/*) {==} filenameforall\n"
        r2 = preflight_bytes(b"%!PS\n" + a85_wrap(body) + b" cvx exec\n")
        self.assertIn("PS_FILE_ENUM", rule_ids(r2))

    def test_concatenated_name(self):
        job = b"%!PS\n<64656c657465> <66696c65> concatstrings cvn cvx exec\n"
        r = preflight_bytes(job)
        self.assertIn("PS_FILE_DELETE", rule_ids(r))

    def test_character_codes_build_name(self):
        job = b"""%!PS
/p 4 string def
p 0 102 put
p 1 105 put
p 2 108 put
p 3 101 put
p cvn cvx exec
"""
        r = preflight_bytes(job)
        self.assertIn("PS_FILE_OPEN", rule_ids(r))

    def test_load_alias(self):
        job = b"%!PS\n/steal /file load def\n(0:/cache.ps) (r) steal\n"
        r = preflight_bytes(job)
        f = next(f for f in r.block_findings() if f.rule_id == "PS_FILE_OPEN")
        self.assertEqual(f.alias, "steal")
        self.assertIn("cache.ps", f.target)

    def test_literal_name_dictionary_alias_is_blocked_conservatively(self):
        job = b"%!PS\n/steal /deletefile def\n(0:/cache.ps) steal\n"
        r = preflight_bytes(job)
        f = next(f for f in r.block_findings() if f.rule_id == "PS_FILE_DELETE")
        self.assertEqual(f.alias, "steal")
        self.assertIn("cache.ps", f.target)

    def test_dictionary_get_and_put_alias(self):
        job = (
            b"%!PS\n"
            b"systemdict /steal systemdict /deletefile get put\n"
            b"(0:/cache.ps) steal\n"
        )
        r = preflight_bytes(job)
        self.assertIn("PS_FILE_DELETE", rule_ids(r))
        self.assertEqual(r.block_findings()[0].alias, "steal")

    def test_procedure_wrapper_through_exec(self):
        job = b"%!PS\n/run-dynamic { exec } def\n<66696c65> cvn cvx run-dynamic\n"
        r = preflight_bytes(job)
        self.assertIn("PS_FILE_OPEN", rule_ids(r))

    def test_double_encoded_program(self):
        inner = b"(0:/x) deletefile\n"
        once = b"<" + inner.hex().encode() + b"> cvx exec\n"
        twice = b"<" + once.hex().encode() + b"> cvx exec\n"
        r = preflight_bytes(b"%!PS\n" + twice)
        self.assertIn("PS_FILE_DELETE", rule_ids(r))
        self.assertTrue(max(f.layer for f in r.block_findings()) >= 2)

    def test_inline_ascii85_filter_stream(self):
        body = b"(0:/spool/other.ps) deletefile\n"
        job = (
            b"%!PS\n"
            b"currentfile /ASCII85Decode filter cvx exec\n"
            + base64.a85encode(body)
            + b"~>\nshowpage\n"
        )
        r = preflight_bytes(job)
        self.assertIn("PS_FILE_DELETE", rule_ids(r))
        self.assertIn("other.ps", r.block_findings()[0].target)


class ReviewRegressionTests(unittest.TestCase):
    def test_dead_redefinition_does_not_shadow_builtin(self):
        jobs = [
            b"%!PS\nfalse { /deletefile {} def } if\n(0:/x) deletefile\n",
            b"%!PS\n/evil { /file {} def } def\n(0:/x) (r) file\n",
        ]
        for job in jobs:
            with self.subTest(job=job[:40]):
                r = preflight_bytes(job)
                self.assertEqual(r.decision, "block", r.human())
                self.assertNotIn("GATEWAY_ANALYSIS_ERROR", rule_ids(r))

    def test_immediate_names(self):
        r1 = preflight_bytes(b"%!PS\n(0:/x) //deletefile\n")
        self.assertIn("PS_FILE_DELETE", rule_ids(r1))
        r2 = preflight_bytes(b"%!PS\n(0:/x) (r) //file\n")
        self.assertIn("PS_FILE_OPEN", rule_ids(r2))

    def test_array_get_and_forall_name_flow(self):
        r1 = preflight_bytes(
            b"%!PS\n/a [/deletefile] def\n(0:/x) a 0 get cvx exec\n"
        )
        self.assertIn("PS_FILE_DELETE", rule_ids(r1))

        r2 = preflight_bytes(
            b"%!PS\n(0:/x) [/deletefile] { cvx exec } forall\n"
        )
        self.assertIn("PS_FILE_DELETE", rule_ids(r2))
        self.assertIn("0:/x", r2.block_findings()[0].target)

    def test_many_comment_lines_do_not_cause_recursion_error(self):
        job = (
            b"%!PS-Adobe-3.0\n"
            + b"%% long CAD header line\n" * 1200
            + b"% run on plotters\n"
            + b"100 100 moveto 200 200 lineto stroke showpage\n"
        )
        r = preflight_bytes(job)
        self.assertEqual(r.decision, "allow", r.human())
        self.assertNotIn("GATEWAY_ANALYSIS_ERROR", rule_ids(r, blocking_only=False))


class PJLTests(unittest.TestCase):
    def test_fs_commands_block_with_targets(self):
        cases = {
            b"FSDELETE": "PJL_FS_DELETE",
            b"FSUPLOAD": "PJL_FS_UPLOAD",
            b"FSDOWNLOAD": "PJL_FS_DOWNLOAD",
            b"FSDIRLIST": "PJL_FS_ENUM",
            b"FSQUERY": "PJL_FS_QUERY",
            b"FSINIT": "PJL_FS_INIT",
        }
        for cmd, rule in cases.items():
            with self.subTest(cmd=cmd):
                job = UEL + b"@PJL " + cmd + b' NAME="0:/secret dir/x.ps"\n'
                r = preflight_bytes(job)
                self.assertIn(rule, rule_ids(r))
                self.assertIn("x.ps", r.block_findings()[0].target)

    def test_normal_pjl_job_and_enter_postscript(self):
        job = (
            UEL
            + b"@PJL JOB NAME=cad-job\n"
            + b"@PJL SET RESOLUTION=600\n"
            + b"@PJL ENTER LANGUAGE=POSTSCRIPT\n"
            + b"%!PS\n100 100 moveto 200 200 lineto stroke showpage\n"
            + UEL
        )
        r = preflight_bytes(job)
        self.assertEqual(r.decision, "allow", r.human())
        self.assertGreaterEqual(r.scanned_pjl_segments, 1)
        self.assertGreaterEqual(r.scanned_postscript_segments, 1)


class NormalLargeJobTests(unittest.TestCase):
    def test_large_vector_cad_job_is_fast_and_allowed(self):
        # About 600k tokens / several MiB; the C prefilter avoids symbolic
        # stack execution over ordinary numeric coordinate streams.
        lines = [b"%!PS-Adobe-3.0\n", b"/CADFont findfont 1 setfont\n"]
        for i in range(60_000):
            lines.append(
                f"{i % 2000} {i % 1500} moveto "
                f"{(i + 37) % 2000} {(i + 91) % 1500} lineto stroke\n".encode()
            )
        data = b"".join(lines)
        t0 = time.time()
        r = preflight_bytes(data)
        elapsed = time.time() - t0
        self.assertEqual(r.decision, "allow", r.human())
        self.assertLess(elapsed, 3.0)

    def test_embedded_encoded_font_is_allowed(self):
        random.seed(17011)
        blob = bytes(random.randrange(256) for _ in range(120_000))
        job = (
            b"%!PS-Adobe-3.0\n%%BeginResource: font EmbeddedCAD\n"
            b"/FontName /EmbeddedCAD def /FontType 1 def\n"
            b"/ASCII85Decode filter pop\n"
            + a85_wrap(blob)
            + b"\n<" + blob[:20_000].hex().encode() + b">\n"
            b"%%EndResource\nshowpage\n"
        )
        r = preflight_bytes(job)
        self.assertEqual(r.decision, "allow", r.human())

    def test_raw_eexec_binary_with_tempting_tokens_is_allowed(self):
        blob = os.urandom(50_000) + b" file deletefile filenameforall " + os.urandom(50_000)
        job = (
            b"%!PS\n/EmbeddedCAD findfont 10 scalefont setfont\n"
            b"currentfile eexec\n" + blob + b"\ncleartomark\nshowpage\n"
        )
        r = preflight_bytes(job)
        self.assertEqual(r.decision, "allow", r.human())


class ReportAndCLITests(unittest.TestCase):
    def test_json_report_is_serializable(self):
        r = preflight_bytes(b"%!PS\n(x) deletefile\n")
        payload = json.dumps(r.to_dict(), ensure_ascii=False)
        self.assertIn("PS_FILE_DELETE", payload)
        self.assertEqual(r.to_dict()["decision"], "block")

    def test_path_api_and_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.prn"
            good = Path(td) / "good.ps"
            bad.write_bytes(b"%!PS\n(0:/x) deletefile\n")
            good.write_bytes(b"%!PS\n72 72 moveto (CAD) show showpage\n")

            self.assertEqual(preflight_path(bad).decision, "block")
            self.assertEqual(main([str(bad), "--json"]), 1)
            self.assertEqual(main([str(good)]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
