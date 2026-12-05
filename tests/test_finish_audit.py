"""finish-audit: the one-page answer, on a project that is clean and one that is not."""
import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from n64dk.commands import review


def run(root, strict=False):
    args = SimpleNamespace(project=str(root), manifests=[str(root)], sources=[str(root / "src")], fixed=[],
                           strict=strict, format="json")
    with contextlib.redirect_stdout(io.StringIO()):
        return review.finish_audit(args)


class FinishAuditTest(unittest.TestCase):
    def test_clean_then_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src/menu_open.c").write_text("void menu_draw(int a);\nvoid menu_open(void) { menu_draw(1); }\n")
            (root / "src/menu_draw.c").write_text("void menu_draw(int a) { }\n")
            (root / "matching_sn.tsv").write_text("0x1000\t0x20\tsrc/menu_open.c\t-O2\tx\n0x1020\t0x10\tsrc/menu_draw.c\t-O2\tx\n")
            self.assertTrue(run(root, strict=True)["clean"])
            (root / "src/func_80001030.c").write_text(
                'extern volatile int busy;\n__asm__(".text\\nf: jr $31");\nvoid g(void) { menu_draw(1, 2); }\n')
            with open(root / "matching_sn.tsv", "a") as handle:
                handle.write("0x1030\t0x10\tsrc/func_80001030.c\t-O2\tx\n")
            report = run(root)
            self.assertFalse(report["clean"])
            self.assertEqual({line["check"] for line in report["lines"] if not line["ok"]},
                             {"ordinary C", "named", "volatile", "signatures"})
            with self.assertRaises(SystemExit):
                run(root, strict=True)


if __name__ == "__main__":
    unittest.main()
