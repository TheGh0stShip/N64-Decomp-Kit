"""credit-audit: what a manifest's bytes are credited to."""
import tempfile
import unittest
from pathlib import Path

from n64dk.match import creditaudit

ASM_IN_C = '''/* Symbolic reconstruction of the reviewed overlay routine. */
__asm__(
    ".set noreorder\\n.text\\n.globl func_800BA0D0\\nfunc_800BA0D0:\\n"
    "addiu $29,$29,-112\\n");
'''
PINNED = 'int f(int a) { register int x __asm__("$2") = a; __asm__("" : "=r"(x) : "0"(x)); return x; }\n'
GOTO = ('extern void *D_80070C88[];\nvoid f(unsigned i) { static void *const u[] = { &&a }; '
        'goto *D_80070C88[i]; a: return; }\n')
ALIAS = 'extern unsigned char controllerQueue[] __asm__("D_80044804");\nint f(void) { return controllerQueue[0]; }\n'
PLAIN = '/* never uses asm( */\nint f(int a, int b) { if (a && b) return 1; return 0; }\n'


class ClassifyTextTest(unittest.TestCase):
    def test_classes(self):
        self.assertEqual(creditaudit.classify_text(ASM_IN_C), ("assembly-in-c", ["file-scope-asm"]))
        self.assertEqual(creditaudit.classify_text(PINNED)[0], "c-with-escape")
        self.assertIn("register-binding", creditaudit.classify_text(PINNED)[1])
        self.assertEqual(creditaudit.classify_text(GOTO), ("c-with-escape", ["computed-goto"]))
        self.assertEqual(creditaudit.classify_text(ALIAS), ("c", ["symbol-alias"]))
        self.assertEqual(creditaudit.classify_text(PLAIN), ("c", []))


class AuditTest(unittest.TestCase):
    def test_rows_are_counted_by_what_their_source_is(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            (project / "src").mkdir()
            for name, text in (("a.c", ASM_IN_C), ("b.c", PLAIN), ("c.c", PLAIN), ("d.c", PINNED)):
                (project / "src" / name).write_text(text)
            (project / "src" / "e.s").write_text("glabel bcopy\n jr $ra\n")
            digest = "0" * 64
            manifest = project / "matching_sn.tsv"
            manifest.write_text("# header\n" + "".join(
                f"{start}\t{size}\tsrc/{name}\t{flags}\t{digest}\n" for start, size, name, flags in (
                    ("0x1000", "0x100", "a.c", "-O2"),
                    ("0x1100", "0x40", "b.c", "--symbol=x:0x80000000 -O2"),
                    ("0x1140", "0x40", "c.c", "--normalizer-schedule-video-runtime-configuration -O2"),
                    ("0x1180", "0x20", "d.c", "-O2"),
                    ("0x11A0", "0x20", "e.s", ""),
                    ("0x11C0", "0x10", "gone.c", "-O2"))))
            report = creditaudit.audit(project, [manifest])
        self.assertEqual(report["units"], {"assembly-in-c": 1, "c": 1, "output-rewrite": 1, "c-with-escape": 1,
                                           "assembly-source": 1, "missing": 1})
        self.assertEqual(report["bytes"]["assembly-in-c"], 0x100)
        self.assertEqual(report["c_bytes"], 0x40)
        self.assertEqual(report["total_bytes"], 0x100 + 0x40 + 0x40 + 0x20 + 0x20 + 0x10)
        self.assertEqual(report["overlaps"], [])
        self.assertEqual(report["address_named_units"], 0)
        self.assertTrue(creditaudit.ADDRESS_NAMED.search("event_bank_func_800A2A68"))
        self.assertTrue(creditaudit.ADDRESS_NAMED.search("overlay_range_0x1b2c0"))
        self.assertFalse(creditaudit.ADDRESS_NAMED.search("hud_power_meter_init"))
        self.assertFalse(creditaudit.ADDRESS_NAMED.search("decode_adpcm_frame16"))
        rewritten = next(row for row in report["rows"] if row.cls == "output-rewrite")
        self.assertEqual(rewritten.rewrite_flags, ["--normalizer-schedule-video-runtime-configuration"])
        self.assertIn("rewrite-flag", rewritten.devices)

    def test_bytes_credited_twice_are_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            (project / "a.c").write_text(PLAIN)
            (project / "b.c").write_text(PLAIN)
            (project / "m.tsv").write_text("0x1000\t0x40\ta.c\t-O2\tx\n0x1020\t0x40\tb.c\t-O2\tx\n")
            report = creditaudit.audit(project, [project / "m.tsv"])
            (project / "other.tsv").write_text("name\tsize\nf\t32\n")
            self.assertEqual(creditaudit.audit(project, [project / "m.tsv", project / "other.tsv"])
                             ["manifests_without_rows"], [str(project / "other.tsv")])
        self.assertEqual(report["overlap_bytes"], 0x20)
        self.assertEqual(report["overlaps"][0]["source"], "b.c")


if __name__ == "__main__":
    unittest.main()
