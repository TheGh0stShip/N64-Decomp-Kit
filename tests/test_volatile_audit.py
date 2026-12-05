"""volatile-audit: a qualifier every unit agrees on, and one only some units need."""
import tempfile
import unittest
from pathlib import Path

from n64dk.match import volatileaudit


class VolatileAuditTest(unittest.TestCase):
    def test_scan(self):
        declared, other = volatileaudit.scan(
            'extern volatile int D_1, D_2[4];\nextern int D_3;\nextern volatile unsigned char q[] __asm__("D_9");\n'
            "/* volatile in a comment */\nvoid f(volatile int *p) { *(volatile int *)&D_3 = 0; asm volatile(\"\"); }\n")
        self.assertEqual(declared, {"D_1": True, "D_2": True, "D_3": False, "q": True})
        self.assertEqual(other, 2)

    def test_classes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.c").write_text("extern volatile int busy;\nextern volatile int forced;\nextern volatile int lone;\n")
            (root / "b.c").write_text("extern volatile int busy;\nextern int forced;\n")
            (root / "c.c").write_text("extern int forced;\nint g(int *p) { return *(volatile int *)p; }\n")
            report = volatileaudit.audit(sorted(root.glob("*.c")))
        self.assertEqual({row["global"]: row["class"] for row in report["globals"]},
                         {"busy": "consistent", "forced": "inconsistent", "lone": "single"})
        self.assertEqual(report["globals"][0]["global"], "forced")
        self.assertEqual((report["globals"][0]["plain_files"], report["local_uses"]), (2, 1))


if __name__ == "__main__":
    unittest.main()
